/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host C11 unit tests for:
 *   - Bounded LRU resident metallib cache inside --air-sandbox (byte budgets,
 *     slot limits, ownership transfer, LRU promotion, unload, oversized reject)
 *   - Per-client sandbox pool slot selection (strict client isolation, zero
 *     thrashing across active clients within pool capacity, LRU eviction)
 *   - IOSurface alias format/image-type compatibility checks on restore
 */
#include "vk_common_gfx_util.h"
#include "vk_sb_lib_cache.h"
#include "vk_tlas_ref_journal.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t *make_blob(size_t len, uint8_t fill) {
  uint8_t *p = (uint8_t *)malloc(len);
  assert(p != NULL);
  memset(p, fill, len);
  return p;
}

static void test_sb_lib_cache_lru_and_byte_budget(void) {
  kido_sb_lib_cache_t c;
  kido_sb_lib_cache_init(&c, 1024u);

  /* Reject zero lib_id and oversized blobs while leaving caller ownership intact. */
  uint8_t *b0 = make_blob(64u, 0x11);
  assert(!kido_sb_lib_cache_put_owned(&c, 0ULL, &b0, 64u));
  assert(b0 != NULL);
  free(b0);

  uint8_t *big = make_blob(2048u, 0x22);
  assert(!kido_sb_lib_cache_put_owned(&c, 99ULL, &big, 2048u));
  assert(big != NULL && c.total_bytes == 0u);
  free(big);

  /* Insert 2 x 400B entries -> 800B resident. */
  uint8_t *b1 = make_blob(400u, 0xA1);
  uint8_t *b2 = make_blob(400u, 0xB2);
  assert(kido_sb_lib_cache_put_owned(&c, 1ULL, &b1, 400u));
  assert(b1 == NULL && c.total_bytes == 400u);
  assert(kido_sb_lib_cache_put_owned(&c, 2ULL, &b2, 400u));
  assert(b2 == NULL && c.total_bytes == 800u);

  /* Touch lib 1 so lib 2 becomes LRU. */
  size_t out_len = 0u;
  const uint8_t *got = kido_sb_lib_cache_get(&c, 1ULL, &out_len);
  assert(got != NULL && out_len == 400u && got[0] == 0xA1);

  /* Insert 400B lib 3: exceeds 1024B -> must evict lib 2 (LRU), keeping lib 1. */
  uint8_t *b3 = make_blob(400u, 0xC3);
  assert(kido_sb_lib_cache_put_owned(&c, 3ULL, &b3, 400u));
  assert(b3 == NULL && c.total_bytes == 800u);
  assert(kido_sb_lib_cache_get(&c, 2ULL, &out_len) == NULL && out_len == 0u);
  got = kido_sb_lib_cache_get(&c, 1ULL, &out_len);
  assert(got != NULL && out_len == 400u && got[0] == 0xA1);
  got = kido_sb_lib_cache_get(&c, 3ULL, &out_len);
  assert(got != NULL && out_len == 400u && got[0] == 0xC3);

  /* Replace existing lib 1 with a new payload: frees old allocation, updates bytes. */
  uint8_t *b1_new = make_blob(512u, 0xD4);
  assert(kido_sb_lib_cache_put_owned(&c, 1ULL, &b1_new, 512u));
  assert(b1_new == NULL && c.total_bytes == 912u);
  got = kido_sb_lib_cache_get(&c, 1ULL, &out_len);
  assert(got != NULL && out_len == 512u && got[0] == 0xD4);

  /* Explicit unload removes entry and reclaims bytes immediately. */
  assert(kido_sb_lib_cache_remove(&c, 3ULL));
  assert(!kido_sb_lib_cache_remove(&c, 3ULL));
  assert(c.total_bytes == 512u);
  kido_sb_lib_cache_destroy(&c);
  assert(c.total_bytes == 0u);
}

static void test_sb_lib_cache_slot_cap(void) {
  kido_sb_lib_cache_t c;
  kido_sb_lib_cache_init(&c, 1024u * 1024u);
  for (uint64_t id = 1ULL; id <= KIDO_AIR_SB_LIB_CACHE_SLOTS + 4u; id++) {
    uint8_t *b = make_blob(128u, (uint8_t)id);
    assert(kido_sb_lib_cache_put_owned(&c, id, &b, 128u));
    assert(b == NULL);
  }
  assert(c.total_bytes == KIDO_AIR_SB_LIB_CACHE_SLOTS * 128u);
  /* Oldest 4 entries must have been evicted; newest 8 must still hit. */
  for (uint64_t id = 1ULL; id <= 4ULL; id++) {
    assert(kido_sb_lib_cache_get(&c, id, NULL) == NULL);
  }
  for (uint64_t id = 5ULL; id <= KIDO_AIR_SB_LIB_CACHE_SLOTS + 4u; id++) {
    size_t len = 0u;
    const uint8_t *p = kido_sb_lib_cache_get(&c, id, &len);
    assert(p != NULL && len == 128u && p[0] == (uint8_t)id);
  }
  kido_sb_lib_cache_destroy(&c);
}

static void test_sb_pool_client_isolation_and_lru(void) {
  kido_sb_pool_meta_t pool[KIDO_AIR_SB_POOL_CAP];
  memset(pool, 0, sizeof(pool));
  bool reuse = false, evict = false;

  /* Four distinct clients (including unowned cid=0) each get a dedicated slot without eviction. */
  const uint32_t cids[4] = {10u, 20u, 30u, 0u};
  for (size_t i = 0u; i < KIDO_AIR_SB_POOL_CAP; i++) {
    size_t idx = kido_sb_pool_select_slot(pool, KIDO_AIR_SB_POOL_CAP, cids[i], &reuse, &evict);
    assert(idx == i && !reuse && !evict);
    pool[idx].alive = true;
    pool[idx].client_id = cids[i];
    pool[idx].last_used = (uint64_t)(i + 1u);
  }

  /* Alternating between clients 10 and 20 reuses their exact slots (zero thrashing). */
  size_t idx10 = kido_sb_pool_select_slot(pool, KIDO_AIR_SB_POOL_CAP, 10u, &reuse, &evict);
  assert(idx10 == 0u && reuse && !evict);
  pool[idx10].last_used = 100ULL;

  size_t idx20 = kido_sb_pool_select_slot(pool, KIDO_AIR_SB_POOL_CAP, 20u, &reuse, &evict);
  assert(idx20 == 1u && reuse && !evict);
  pool[idx20].last_used = 101ULL;

  /* Client 0 (unowned / checkpoint restore fallback) must NEVER be reused across calls;
   * it must evict the prior client_id == 0 slot in-place instead of sharing or consuming other slots. */
  size_t idx0 = kido_sb_pool_select_slot(pool, KIDO_AIR_SB_POOL_CAP, 0u, &reuse, &evict);
  assert(idx0 == 3u && !reuse && evict);
  pool[idx0].last_used = 102ULL;

  /* Verify client 0 also does not consume free slots when an alive client 0 slot already exists. */
  kido_sb_pool_meta_t pool0[KIDO_AIR_SB_POOL_CAP];
  memset(pool0, 0, sizeof(pool0));
  size_t a0 = kido_sb_pool_select_slot(pool0, KIDO_AIR_SB_POOL_CAP, 0u, &reuse, &evict);
  assert(a0 == 0u && !reuse && !evict);
  pool0[a0].alive = true;
  pool0[a0].client_id = 0u;
  pool0[a0].last_used = 1ULL;
  size_t b0 = kido_sb_pool_select_slot(pool0, KIDO_AIR_SB_POOL_CAP, 0u, &reuse, &evict);
  assert(b0 == 0u && !reuse && evict);

  /* 5th client (40) must evict LRU slot 2 (client 30, last_used=3), never active slots. */
  size_t idx40 = kido_sb_pool_select_slot(pool, KIDO_AIR_SB_POOL_CAP, 40u, &reuse, &evict);
  assert(idx40 == 2u && !reuse && evict);
}

static void test_iosurf_alias_compatibility(void) {
  kido_vk_pixfmt_t pf_rgba32f, pf_r8, pf_rgba8, pf_rgba8_srgb, pf_bgra8, pf_d24s8, pf_s8_fb;
  assert(kido_vk_map_pixel_format_ex(125u, 0u, &pf_rgba32f));  /* RGBA32Float (16B) */
  assert(kido_vk_map_pixel_format_ex(10u, 0u, &pf_r8));        /* R8Unorm (1B) */
  assert(kido_vk_map_pixel_format_ex(70u, 0u, &pf_rgba8));     /* RGBA8Unorm (4B) */
  assert(kido_vk_map_pixel_format_ex(71u, 0u, &pf_rgba8_srgb));/* RGBA8Unorm_sRGB (4B) */
  assert(kido_vk_map_pixel_format_ex(80u, 0u, &pf_bgra8));     /* BGRA8Unorm (4B) */
  assert(kido_vk_map_pixel_format_ex(260u, KIDO_VK_FMT_FALLBACK_D24S8, &pf_d24s8));
  assert(kido_vk_map_pixel_format_ex(253u, KIDO_VK_FMT_FALLBACK_S8_TO_D24S8, &pf_s8_fb));

  /* Same-format 2D alias succeeds even when backing is not mutable. */
  assert(kido_vk_iosurf_alias_compatible(&pf_rgba8, VK_IMAGE_TYPE_2D, false, false, 1u, 1u, false,
                                         0u, 0u, &pf_rgba8, VK_IMAGE_TYPE_2D, VK_IMAGE_VIEW_TYPE_2D,
                                         0u, 0u));

  /* Cross-format 4bpp aliases require backing_mutable_format == true. */
  assert(!kido_vk_iosurf_alias_compatible(&pf_rgba8, VK_IMAGE_TYPE_2D, false, false, 1u, 1u, false,
                                          0u, 0u, &pf_rgba8_srgb, VK_IMAGE_TYPE_2D,
                                          VK_IMAGE_VIEW_TYPE_2D, 0u, 0u));
  assert(kido_vk_iosurf_alias_compatible(&pf_rgba8, VK_IMAGE_TYPE_2D, false, true, 1u, 1u, false,
                                         0u, 0u, &pf_rgba8_srgb, VK_IMAGE_TYPE_2D,
                                         VK_IMAGE_VIEW_TYPE_2D, 0u, 0u));
  assert(kido_vk_iosurf_alias_compatible(&pf_rgba8, VK_IMAGE_TYPE_2D, false, true, 1u, 1u, false,
                                         0u, 0u, &pf_bgra8, VK_IMAGE_TYPE_2D, VK_IMAGE_VIEW_TYPE_2D,
                                         0u, 0u));

  /* Tampered R8 alias over RGBA32Float backing (16x texel mismatch) MUST be rejected. */
  assert(!kido_vk_iosurf_alias_compatible(&pf_rgba32f, VK_IMAGE_TYPE_2D, false, true, 1u, 1u, false,
                                          0u, 0u, &pf_r8, VK_IMAGE_TYPE_2D, VK_IMAGE_VIEW_TYPE_2D,
                                          0u, 0u));
  assert(!kido_vk_iosurf_alias_compatible(&pf_r8, VK_IMAGE_TYPE_2D, false, true, 1u, 1u, false,
                                          0u, 0u, &pf_rgba32f, VK_IMAGE_TYPE_2D,
                                          VK_IMAGE_VIEW_TYPE_2D, 0u, 0u));

  /* Depth/stencil and S8->D24S8 fallback aspect mismatches MUST be rejected. */
  assert(!kido_vk_iosurf_alias_compatible(&pf_d24s8, VK_IMAGE_TYPE_2D, false, true, 1u, 1u, false,
                                          0u, 0u, &pf_s8_fb, VK_IMAGE_TYPE_2D,
                                          VK_IMAGE_VIEW_TYPE_2D, 0u, 0u));

  /* Mismatched image type, layer counts, MSAA, cube-array capability, or sw-decoded mismatch MUST fail. */
  assert(!kido_vk_iosurf_alias_compatible(&pf_rgba8, VK_IMAGE_TYPE_2D, false, true, 1u, 1u, false,
                                          0u, 0u, &pf_rgba8, VK_IMAGE_TYPE_3D,
                                          VK_IMAGE_VIEW_TYPE_3D, 0u, 0u));
  assert(!kido_vk_iosurf_alias_compatible(&pf_rgba8, VK_IMAGE_TYPE_2D, false, true, 6u, 1u, false,
                                          0u, 0u, &pf_rgba8, VK_IMAGE_TYPE_2D,
                                          VK_IMAGE_VIEW_TYPE_CUBE, 0u, 0u));
  assert(!kido_vk_iosurf_alias_compatible(&pf_rgba8, VK_IMAGE_TYPE_2D, true, true, 1u, 1u, false,
                                          0u, 0u, &pf_rgba8, VK_IMAGE_TYPE_2D,
                                          VK_IMAGE_VIEW_TYPE_CUBE, 0u, 0u));
  assert(kido_vk_iosurf_alias_compatible(&pf_rgba8, VK_IMAGE_TYPE_2D, true, true, 6u, 1u, false,
                                         0u, 0u, &pf_rgba8, VK_IMAGE_TYPE_2D,
                                         VK_IMAGE_VIEW_TYPE_CUBE, 0u, 0u));
  assert(!kido_vk_iosurf_alias_compatible(&pf_rgba8, VK_IMAGE_TYPE_2D, true, true, 12u, 1u, false,
                                          0u, 0u, &pf_rgba8, VK_IMAGE_TYPE_2D,
                                          VK_IMAGE_VIEW_TYPE_CUBE_ARRAY, 0u, 0u));
  assert(kido_vk_iosurf_alias_compatible(&pf_rgba8, VK_IMAGE_TYPE_2D, true, true, 12u, 1u, true,
                                         0u, 0u, &pf_rgba8, VK_IMAGE_TYPE_2D,
                                         VK_IMAGE_VIEW_TYPE_CUBE_ARRAY, 0u, 0u));
  assert(!kido_vk_iosurf_alias_compatible(&pf_rgba8, VK_IMAGE_TYPE_2D, false, true, 2u, 1u, false,
                                          0u, 0u, &pf_rgba8, VK_IMAGE_TYPE_2D,
                                          VK_IMAGE_VIEW_TYPE_2D, 0u, 0u));
  assert(!kido_vk_iosurf_alias_compatible(&pf_rgba8, VK_IMAGE_TYPE_2D, true, true, 6u, 4u, true,
                                          0u, 0u, &pf_rgba8, VK_IMAGE_TYPE_2D,
                                          VK_IMAGE_VIEW_TYPE_CUBE, 0u, 0u));
  assert(!kido_vk_iosurf_alias_compatible(&pf_rgba8, VK_IMAGE_TYPE_2D, false, true, 1u, 1u, false,
                                          130u, 0u, &pf_rgba8, VK_IMAGE_TYPE_2D,
                                          VK_IMAGE_VIEW_TYPE_2D, 0u, 0u));
}

typedef struct {
  bool active;
  bool pending_destroy;
  uint32_t inflight_refs;
  uint32_t tlas_refs;
  size_t *tlas_blas_idx;
  uint32_t tlas_blas_cnt;
  uint32_t destroy_count;
} mock_as_t;

typedef struct {
  mock_as_t slots[4];
} mock_as_world_t;

static void mock_drop_blas(size_t bidx, void *ctx) {
  mock_as_world_t *w = (mock_as_world_t *)ctx;
  mock_as_t *b = &w->slots[bidx];
  if (b->tlas_refs > 0u) b->tlas_refs--;
  if (b->active && b->inflight_refs == 0u && b->tlas_refs == 0u && b->pending_destroy) {
    b->active = false;
    b->destroy_count++;
  }
}

static void mock_rollback_tlas(size_t tidx, size_t *restore_idx, uint32_t restore_cnt, void *ctx) {
  mock_as_world_t *w = (mock_as_world_t *)ctx;
  mock_as_t *t = &w->slots[tidx];
  for (uint32_t i = 0u; i < t->tlas_blas_cnt; i++) {
    mock_drop_blas(t->tlas_blas_idx[i], w);
  }
  free(t->tlas_blas_idx);
  t->tlas_blas_idx = restore_idx;
  t->tlas_blas_cnt = restore_cnt;
}

static void test_tlas_blas_deferred_drop_and_rollback(void) {
  mock_as_world_t w;
  memset(&w, 0, sizeof(w));
  /* Slot 0 = TLAS T, Slot 1 = BLAS A (pending_destroy), Slot 2 = BLAS B, Slot 3 = BLAS C. */
  for (size_t i = 0u; i < 4u; i++) w.slots[i].active = true;
  w.slots[1].pending_destroy = true;
  w.slots[1].tlas_refs = 1u;
  w.slots[0].tlas_blas_idx = (size_t *)malloc(sizeof(size_t));
  assert(w.slots[0].tlas_blas_idx != NULL);
  w.slots[0].tlas_blas_idx[0] = 1u;
  w.slots[0].tlas_blas_cnt = 1u;

  /* Case 1: Same-CB TLAS rebuild replaces BLAS A with BLAS B while A.inflight_refs == 0.
   * BLAS A must stay alive until GPU slot retirement commits the deferred drop. */
  kido_vk_tlas_ref_journal_t j;
  memset(&j, 0, sizeof(j));
  assert(kido_vk_tlas_journal_push(&j, 0u, w.slots[0].tlas_blas_idx, w.slots[0].tlas_blas_cnt));
  size_t *b_refs = (size_t *)malloc(sizeof(size_t));
  assert(b_refs != NULL);
  b_refs[0] = 2u;
  w.slots[2].tlas_refs++;
  w.slots[0].tlas_blas_idx = b_refs;
  w.slots[0].tlas_blas_cnt = 1u;

  /* Still recording / pre-submit: BLAS A is alive with tlas_refs == 1 (no UAF). */
  assert(w.slots[1].active && w.slots[1].tlas_refs == 1u && w.slots[1].destroy_count == 0u);
  assert(w.slots[2].tlas_refs == 1u);

  /* GPU fence signals and slot retires -> BLAS A ref drops to 0 and destroys cleanly. */
  kido_vk_tlas_journal_commit_retire(&j, mock_drop_blas, &w);
  assert(!w.slots[1].active && w.slots[1].tlas_refs == 0u && w.slots[1].destroy_count == 1u);
  assert(w.slots[2].active && w.slots[2].tlas_refs == 1u);
  assert(j.len == 0u);

  /* Case 2: Chained rebuilds [B] -> [C] -> [] in one CB followed by unsubmitted error rollback
   * unwinds in LIFO order back to [B] without leaking or corrupting tlas_refs. */
  w.slots[2].pending_destroy = true;
  assert(kido_vk_tlas_journal_push(&j, 0u, w.slots[0].tlas_blas_idx, w.slots[0].tlas_blas_cnt));
  size_t *c_refs = (size_t *)malloc(sizeof(size_t));
  assert(c_refs != NULL);
  c_refs[0] = 3u;
  w.slots[3].tlas_refs++;
  w.slots[0].tlas_blas_idx = c_refs;
  w.slots[0].tlas_blas_cnt = 1u;

  assert(kido_vk_tlas_journal_push(&j, 0u, w.slots[0].tlas_blas_idx, w.slots[0].tlas_blas_cnt));
  w.slots[0].tlas_blas_idx = NULL;
  w.slots[0].tlas_blas_cnt = 0u;

  assert(w.slots[2].active && w.slots[2].tlas_refs == 1u);
  assert(w.slots[3].active && w.slots[3].tlas_refs == 1u);

  kido_vk_tlas_journal_rollback(&j, mock_rollback_tlas, &w);
  assert(j.len == 0u);
  assert(w.slots[0].tlas_blas_cnt == 1u && w.slots[0].tlas_blas_idx[0] == 2u);
  assert(w.slots[2].active && w.slots[2].tlas_refs == 1u && w.slots[2].destroy_count == 0u);
  assert(w.slots[3].active && w.slots[3].tlas_refs == 0u);

  free(w.slots[0].tlas_blas_idx);
  kido_vk_tlas_journal_destroy(&j);
}

int main(void) {
  test_sb_lib_cache_lru_and_byte_budget();
  test_sb_lib_cache_slot_cap();
  test_sb_pool_client_isolation_and_lru();
  test_iosurf_alias_compatibility();
  test_tlas_blas_deferred_drop_and_rollback();
  printf("vk_sb_lib_cache_test: ALL TESTS PASSED\n");
  return 0;
}
