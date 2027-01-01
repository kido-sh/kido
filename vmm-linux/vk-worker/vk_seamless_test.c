/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests for kido-vk-worker Seamless DMA-BUF wire framing, validation,
 * crop bounds/overflow handling, per-client bounded LRU cookie cache with
 * deferred destruction, non-blocking slot selection, DMA-BUF FD validation,
 * and Linux AF_UNIX SOCK_SEQPACKET / lockfile / inode-checked unlink /
 * SO_PEERCRED / SCM_RIGHTS.
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "vk_seamless.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static void test_wire_layout_and_validation(void) {
  assert(sizeof(kido_vk_coh_req_t) == 72u);
  assert(sizeof(kido_vk_coh_resp_t) == 32u);

  kido_vk_coh_req_t req;
  memset(&req, 0, sizeof(req));
  req.magic = KIDO_SEAMLESS_MAGIC;
  req.version = KIDO_SEAMLESS_VERSION;
  req.op = KIDO_SEAMLESS_OP_PING;
  req.seq = 7u;
  assert(kido_vk_coh_validate_req(&req, false) == 0);
  assert(kido_vk_coh_validate_req(&req, true) == -EINVAL);
  req.flags = 1u;
  assert(kido_vk_coh_validate_req(&req, false) == -EINVAL);

  /* Bad magic / version / op */
  req.flags = 0u;
  req.magic = 0xDEADBEEFu;
  assert(kido_vk_coh_validate_req(&req, false) == -EINVAL);
  req.magic = KIDO_SEAMLESS_MAGIC;
  req.version = 2u;
  assert(kido_vk_coh_validate_req(&req, false) == -EINVAL);
  req.version = KIDO_SEAMLESS_VERSION;
  req.op = 99u;
  assert(kido_vk_coh_validate_req(&req, false) == -EINVAL);

  /* POLL_DISPLAY */
  req.op = KIDO_SEAMLESS_OP_POLL_DISPLAY;
  req.flags = 0u;
  assert(kido_vk_coh_validate_req(&req, false) == 0);
  assert(kido_vk_coh_validate_req(&req, true) == -EINVAL);
  req.flags = 1u;
  assert(kido_vk_coh_validate_req(&req, false) == -EINVAL);
  req.flags = 0u;

  /* EVICT_DMABUF */
  req.op = KIDO_SEAMLESS_OP_EVICT_DMABUF;
  req.dmabuf_cookie = 0ULL;
  assert(kido_vk_coh_validate_req(&req, false) == -EINVAL);
  req.dmabuf_cookie = 42ULL;
  assert(kido_vk_coh_validate_req(&req, false) == 0);
  assert(kido_vk_coh_validate_req(&req, true) == -EINVAL);

  /* REGISTER_DMABUF requires an attached FD and valid target layout. */
  req.op = KIDO_SEAMLESS_OP_REGISTER_DMABUF;
  req.flags = 0u;
  req.dmabuf_cookie = 100ULL;
  req.dst_width = 512u;
  req.dst_height = 384u;
  req.dst_stride = 2048u;
  req.drm_fourcc = KIDO_SEAMLESS_DRM_FORMAT_ARGB8888;
  req.drm_modifier = KIDO_SEAMLESS_DRM_MOD_LINEAR;
  assert(kido_vk_coh_validate_req(&req, true) == 0);
  assert(kido_vk_coh_validate_req(&req, false) == -EINVAL);
  req.flags = 1u;
  assert(kido_vk_coh_validate_req(&req, true) == -EINVAL);

  /* BLIT_IOSURFACE valid AR24 linear and XR24 explicit modifier */
  memset(&req, 0, sizeof(req));
  req.magic = KIDO_SEAMLESS_MAGIC;
  req.version = KIDO_SEAMLESS_VERSION;
  req.op = KIDO_SEAMLESS_OP_BLIT_IOSURFACE;
  req.dmabuf_cookie = 100ULL;
  req.dst_width = 1280u;
  req.dst_height = 800u;
  req.dst_stride = 5120u;
  req.drm_fourcc = KIDO_SEAMLESS_DRM_FORMAT_ARGB8888;
  req.drm_modifier = KIDO_SEAMLESS_DRM_MOD_LINEAR;
  assert(kido_vk_coh_validate_req(&req, false) == 0);
  assert(kido_vk_coh_validate_req(&req, true) == 0);

  req.drm_fourcc = KIDO_SEAMLESS_DRM_FORMAT_XRGB8888;
  req.drm_modifier = 0x0800000000000001ULL;
  assert(kido_vk_coh_validate_req(&req, true) == 0);

  /* Reject unknown flags, corner radius without ROUNDED_MASK, XR24 rounded corners, oversized radius */
  req.flags = 0x8u;
  assert(kido_vk_coh_validate_req(&req, true) == -EINVAL);
  req.flags = kido_vk_coh_pack_corner_radius(16u);
  assert(kido_vk_coh_validate_req(&req, true) == -EINVAL);
  /* XR24 discards alpha, so ROUNDED_MASK with radius > 0 must be rejected while radius == 0 is allowed. */
  req.flags = KIDO_SEAMLESS_REQ_FLAG_HAS_CROP_RECT | KIDO_SEAMLESS_REQ_FLAG_SRC_DISPLAY |
              KIDO_SEAMLESS_REQ_FLAG_ROUNDED_MASK | kido_vk_coh_pack_corner_radius(16u);
  assert(kido_vk_coh_validate_req(&req, true) == -EINVAL);
  req.flags = KIDO_SEAMLESS_REQ_FLAG_SRC_DISPLAY | KIDO_SEAMLESS_REQ_FLAG_ROUNDED_MASK |
              kido_vk_coh_pack_corner_radius(0u);
  assert(kido_vk_coh_validate_req(&req, true) == 0);
  req.drm_fourcc = KIDO_SEAMLESS_DRM_FORMAT_ARGB8888;
  req.flags = KIDO_SEAMLESS_REQ_FLAG_HAS_CROP_RECT | KIDO_SEAMLESS_REQ_FLAG_SRC_DISPLAY |
              KIDO_SEAMLESS_REQ_FLAG_ROUNDED_MASK | kido_vk_coh_pack_corner_radius(16u);
  assert(kido_vk_coh_req_corner_radius(req.flags) == 16u);
  assert(kido_vk_coh_validate_req(&req, true) == 0);
  req.flags = KIDO_SEAMLESS_REQ_FLAG_SRC_DISPLAY | KIDO_SEAMLESS_REQ_FLAG_ROUNDED_MASK |
              kido_vk_coh_pack_corner_radius(KIDO_SEAMLESS_MAX_CORNER_RADIUS + 1u);
  assert(kido_vk_coh_validate_req(&req, true) == -EINVAL);
  req.flags = KIDO_SEAMLESS_REQ_FLAG_HAS_CROP_RECT;
  assert(kido_vk_coh_validate_req(&req, true) == 0);
  req.dmabuf_cookie = 0ULL;
  assert(kido_vk_coh_validate_req(&req, true) == -EINVAL);
  req.dmabuf_cookie = 100ULL;
  req.drm_fourcc = 0x34324241u; /* AB24 unsupported */
  assert(kido_vk_coh_validate_req(&req, true) == -EINVAL);
  req.drm_fourcc = KIDO_SEAMLESS_DRM_FORMAT_ARGB8888;
  req.drm_modifier = KIDO_SEAMLESS_DRM_MOD_INVALID;
  assert(kido_vk_coh_validate_req(&req, true) == -EINVAL);
  req.drm_modifier = KIDO_SEAMLESS_DRM_MOD_LINEAR;

  /* Bounds and integer-overflow checks */
  req.dst_width = 0u;
  assert(kido_vk_coh_validate_req(&req, true) == -EINVAL);
  req.dst_width = KIDO_SEAMLESS_MAX_DIM + 1u;
  req.dst_stride = (KIDO_SEAMLESS_MAX_DIM + 1u) * 4u;
  assert(kido_vk_coh_validate_req(&req, true) == -EINVAL);
  req.dst_width = 1280u;
  req.dst_height = 0u;
  assert(kido_vk_coh_validate_req(&req, true) == -EINVAL);
  req.dst_height = KIDO_SEAMLESS_MAX_DIM + 1u;
  assert(kido_vk_coh_validate_req(&req, true) == -EINVAL);
  req.dst_height = 800u;

  /* Stride too small or unaligned for linear or absurd byte total */
  req.dst_stride = 1280u * 4u - 4u;
  assert(kido_vk_coh_validate_req(&req, true) == -EINVAL);
  req.dst_stride = 1280u * 4u + 2u;
  assert(kido_vk_coh_validate_req(&req, true) == -EINVAL);
  req.dst_stride = UINT32_MAX;
  assert(kido_vk_coh_validate_req(&req, true) == -EINVAL);

  kido_vk_coh_resp_t resp;
  kido_vk_coh_init_resp(&resp, KIDO_SEAMLESS_OP_BLIT_IOSURFACE, 99u, -ENOENT);
  assert(resp.magic == KIDO_SEAMLESS_MAGIC);
  assert(resp.version == KIDO_SEAMLESS_VERSION);
  assert(resp.op == KIDO_SEAMLESS_OP_BLIT_IOSURFACE);
  assert(resp.seq == 99u);
  assert(resp.status == -ENOENT);
  assert(resp.flags == 0u);
}

static void test_crop_bounds(void) {
  kido_vk_coh_req_t req;
  kido_vk_coh_rect_t r;
  memset(&req, 0, sizeof(req));

  /* Without HAS_CROP_RECT: always full source extent. */
  req.src_x = 100u;
  req.src_w = 50u;
  assert(kido_vk_coh_resolve_crop(&req, 1920u, 1080u, &r));
  assert(r.x == 0u && r.y == 0u && r.w == 1920u && r.h == 1080u);

  /* With HAS_CROP_RECT and src_w/src_h == 0: remaining full extent from (x, y). */
  req.flags = KIDO_SEAMLESS_REQ_FLAG_HAS_CROP_RECT;
  req.src_x = 100u;
  req.src_y = 80u;
  req.src_w = 0u;
  req.src_h = 0u;
  assert(kido_vk_coh_resolve_crop(&req, 1920u, 1080u, &r));
  assert(r.x == 100u && r.y == 80u && r.w == 1820u && r.h == 1000u);

  /* Explicit valid subrect */
  req.src_x = 64u;
  req.src_y = 32u;
  req.src_w = 512u;
  req.src_h = 256u;
  assert(kido_vk_coh_resolve_crop(&req, 1920u, 1080u, &r));
  assert(r.x == 64u && r.y == 32u && r.w == 512u && r.h == 256u);

  /* Exact boundary fit */
  req.src_x = 1000u;
  req.src_y = 500u;
  req.src_w = 920u;
  req.src_h = 580u;
  assert(kido_vk_coh_resolve_crop(&req, 1920u, 1080u, &r));
  assert(r.x == 1000u && r.y == 500u && r.w == 920u && r.h == 580u);

  /* Out-of-bounds and uint16 overflow attempts */
  req.src_w = 921u;
  assert(!kido_vk_coh_resolve_crop(&req, 1920u, 1080u, &r));
  req.src_w = 920u;
  req.src_h = 581u;
  assert(!kido_vk_coh_resolve_crop(&req, 1920u, 1080u, &r));
  req.src_x = 1920u;
  req.src_y = 0u;
  req.src_w = 0u;
  req.src_h = 0u;
  assert(!kido_vk_coh_resolve_crop(&req, 1920u, 1080u, &r));
  req.src_x = 65535u;
  req.src_w = 65535u;
  assert(!kido_vk_coh_resolve_crop(&req, 1920u, 1080u, &r));
  assert(!kido_vk_coh_resolve_crop(&req, 0u, 1080u, &r));
}

static void test_slot_saturation_nonblocking(void) {
  bool busy[KIDO_SEAMLESS_BLIT_SLOTS];
  memset(busy, 0, sizeof(busy));
  uint32_t next = 0u;

  /* Fill all 8 slots cleanly in round-robin order. */
  for (uint32_t i = 0u; i < KIDO_SEAMLESS_BLIT_SLOTS; i++) {
    int idx = kido_vk_coh_pick_idle_slot(busy, KIDO_SEAMLESS_BLIT_SLOTS, &next);
    assert(idx == (int)i);
    busy[idx] = true;
  }

  /* 9th concurrent acquire must immediately return -EAGAIN without blocking. */
  uint32_t saved_next = next;
  assert(kido_vk_coh_pick_idle_slot(busy, KIDO_SEAMLESS_BLIT_SLOTS, &next) == -EAGAIN);
  assert(next == saved_next);

  /* Retiring slot 3 makes it immediately reusable. */
  busy[3] = false;
  int reused = kido_vk_coh_pick_idle_slot(busy, KIDO_SEAMLESS_BLIT_SLOTS, &next);
  assert(reused == 3);
  busy[reused] = true;
  assert(kido_vk_coh_pick_idle_slot(busy, KIDO_SEAMLESS_BLIT_SLOTS, &next) == -EAGAIN);

  /* Invalid arguments return -EINVAL. */
  assert(kido_vk_coh_pick_idle_slot(NULL, KIDO_SEAMLESS_BLIT_SLOTS, &next) == -EINVAL);
  assert(kido_vk_coh_pick_idle_slot(busy, 0u, &next) == -EINVAL);
  assert(kido_vk_coh_pick_idle_slot(busy, KIDO_SEAMLESS_BLIT_SLOTS, NULL) == -EINVAL);
}

typedef struct {
  uint64_t id;
  bool destroyed;
} fake_dst_t;

typedef struct {
  size_t destroy_count;
  uint64_t last_destroyed_id;
} fake_destroy_ctx_t;

static void fake_destroy_fn(void *user_data, void *ctx) {
  fake_dst_t *d = (fake_dst_t *)user_data;
  fake_destroy_ctx_t *dc = (fake_destroy_ctx_t *)ctx;
  assert(!d->destroyed);
  d->destroyed = true;
  dc->destroy_count++;
  dc->last_destroyed_id = d->id;
}

static void test_lru_cache_client_isolation_and_deferred_destroy(void) {
  kido_vk_coh_cache_t cache;
  fake_destroy_ctx_t dctx;
  memset(&dctx, 0, sizeof(dctx));

  /* Reject invalid capacities. */
  assert(!kido_vk_coh_cache_init(&cache, 0u, fake_destroy_fn, &dctx));
  assert(!kido_vk_coh_cache_init(&cache, KIDO_SEAMLESS_MAX_CACHED_DMABUFS + 1u, fake_destroy_fn, &dctx));

  /* Verify per-client (client_id, cookie) isolation and disconnect eviction. */
  assert(kido_vk_coh_cache_init(&cache, 8u, fake_destroy_fn, &dctx));
  fake_dst_t c_objs[4];
  for (size_t i = 0u; i < 4u; i++) {
    c_objs[i].id = (uint64_t)(100u + i);
    c_objs[i].destroyed = false;
  }

  /* Reject zero client_id or zero cookie. */
  assert(kido_vk_coh_cache_insert(&cache, 0ULL, 1ULL, 64u, 64u, 256u,
                                  KIDO_SEAMLESS_DRM_FORMAT_ARGB8888, 0ULL, &c_objs[0]) == NULL);
  assert(kido_vk_coh_cache_insert(&cache, 1ULL, 0ULL, 64u, 64u, 256u,
                                  KIDO_SEAMLESS_DRM_FORMAT_ARGB8888, 0ULL, &c_objs[0]) == NULL);

  /* Client 1 and Client 2 both insert cookie=1; must remain completely isolated. */
  kido_vk_coh_cache_item_t *c1_k1 = kido_vk_coh_cache_insert(
      &cache, 1ULL, 1ULL, 100u, 100u, 400u, KIDO_SEAMLESS_DRM_FORMAT_ARGB8888, 0ULL, &c_objs[0]);
  kido_vk_coh_cache_item_t *c1_k2 = kido_vk_coh_cache_insert(
      &cache, 1ULL, 2ULL, 100u, 100u, 400u, KIDO_SEAMLESS_DRM_FORMAT_ARGB8888, 0ULL, &c_objs[1]);
  kido_vk_coh_cache_item_t *c2_k1 = kido_vk_coh_cache_insert(
      &cache, 2ULL, 1ULL, 100u, 100u, 400u, KIDO_SEAMLESS_DRM_FORMAT_ARGB8888, 0ULL, &c_objs[2]);
  assert(c1_k1 && c1_k2 && c2_k1 && c1_k1 != c2_k1);
  assert(cache.count == 3u);
  assert(kido_vk_coh_cache_lookup(&cache, 1ULL, 1ULL) == c1_k1);
  assert(kido_vk_coh_cache_lookup(&cache, 2ULL, 1ULL) == c2_k1);

  /* Client 2 evicting cookie=1 must NOT affect Client 1's cookie=1. */
  assert(kido_vk_coh_cache_evict(&cache, 2ULL, 1ULL));
  assert(c_objs[2].destroyed);
  assert(!c_objs[0].destroyed);
  assert(kido_vk_coh_cache_lookup(&cache, 2ULL, 1ULL) == NULL);
  assert(kido_vk_coh_cache_lookup(&cache, 1ULL, 1ULL) == c1_k1);

  /* Re-insert for Client 2, pin Client 1 cookie=2, then disconnect Client 1. */
  c_objs[3].destroyed = false;
  kido_vk_coh_cache_item_t *c2_k1b = kido_vk_coh_cache_insert(
      &cache, 2ULL, 1ULL, 200u, 200u, 800u, KIDO_SEAMLESS_DRM_FORMAT_ARGB8888, 0ULL, &c_objs[3]);
  assert(c2_k1b != NULL);
  kido_vk_coh_cache_item_retain(c1_k2);
  assert(kido_vk_coh_cache_evict_client(&cache, 1ULL) == 2u);
  assert(cache.count == 1u);
  assert(c_objs[0].destroyed);
  assert(!c_objs[1].destroyed); /* deferred until pin release */
  assert(!c_objs[3].destroyed); /* Client 2 untouched */
  assert(kido_vk_coh_cache_lookup(&cache, 1ULL, 1ULL) == NULL);
  assert(kido_vk_coh_cache_lookup(&cache, 1ULL, 2ULL) == NULL);
  assert(kido_vk_coh_cache_lookup(&cache, 2ULL, 1ULL) == c2_k1b);

  kido_vk_coh_cache_item_release(&cache, c1_k2);
  assert(c_objs[1].destroyed);
  kido_vk_coh_cache_destroy(&cache);
  assert(c_objs[3].destroyed);
  assert(dctx.destroy_count == 4u);

  /* Test small capacity LRU eviction and pin protection. */
  memset(&dctx, 0, sizeof(dctx));
  assert(kido_vk_coh_cache_init(&cache, 3u, fake_destroy_fn, &dctx));
  fake_dst_t objs[6];
  for (size_t i = 0u; i < 6u; i++) {
    objs[i].id = (uint64_t)(i + 1u);
    objs[i].destroyed = false;
  }

  kido_vk_coh_cache_item_t *i1 = kido_vk_coh_cache_insert(
      &cache, 1ULL, 1ULL, 100u, 100u, 400u, KIDO_SEAMLESS_DRM_FORMAT_ARGB8888, 0ULL, &objs[0]);
  kido_vk_coh_cache_item_t *i2 = kido_vk_coh_cache_insert(
      &cache, 1ULL, 2ULL, 200u, 100u, 800u, KIDO_SEAMLESS_DRM_FORMAT_ARGB8888, 0ULL, &objs[1]);
  kido_vk_coh_cache_item_t *i3 = kido_vk_coh_cache_insert(
      &cache, 1ULL, 3ULL, 300u, 100u, 1200u, KIDO_SEAMLESS_DRM_FORMAT_XRGB8888, 0ULL, &objs[2]);
  assert(i1 && i2 && i3);
  assert(cache.count == 3u);

  /* Touch cookie 1 so cookie 2 becomes LRU. */
  assert(kido_vk_coh_cache_lookup(&cache, 1ULL, 1ULL) == i1);
  assert(kido_vk_coh_cache_item_matches(i1, 100u, 100u, 400u, KIDO_SEAMLESS_DRM_FORMAT_ARGB8888, 0ULL));
  assert(!kido_vk_coh_cache_item_matches(i1, 101u, 100u, 400u, KIDO_SEAMLESS_DRM_FORMAT_ARGB8888, 0ULL));
  assert(kido_vk_coh_cache_item_matches_subrect(i1, 80u, 60u, 400u, KIDO_SEAMLESS_DRM_FORMAT_ARGB8888, 0ULL));
  assert(!kido_vk_coh_cache_item_matches_subrect(i1, 101u, 100u, 400u, KIDO_SEAMLESS_DRM_FORMAT_ARGB8888, 0ULL));
  assert(!kido_vk_coh_cache_item_matches_subrect(i1, 0u, 60u, 400u, KIDO_SEAMLESS_DRM_FORMAT_ARGB8888, 0ULL));

  /* Inserting cookie 4 must evict cookie 2 (LRU). */
  kido_vk_coh_cache_item_t *i4 = kido_vk_coh_cache_insert(
      &cache, 1ULL, 4ULL, 400u, 100u, 1600u, KIDO_SEAMLESS_DRM_FORMAT_ARGB8888, 0ULL, &objs[3]);
  assert(i4 != NULL);
  assert(cache.count == 3u);
  assert(objs[1].destroyed);
  assert(dctx.destroy_count == 1u);
  assert(dctx.last_destroyed_id == 2ULL);
  assert(kido_vk_coh_cache_lookup(&cache, 1ULL, 2ULL) == NULL);

  /* Pin cookie 3 (now LRU) as in-flight; inserting cookie 5 should prefer evicting idle cookie 1. */
  kido_vk_coh_cache_item_retain(i3);
  kido_vk_coh_cache_item_t *i5 = kido_vk_coh_cache_insert(
      &cache, 1ULL, 5ULL, 500u, 100u, 2000u, KIDO_SEAMLESS_DRM_FORMAT_ARGB8888, 0ULL, &objs[4]);
  assert(i5 != NULL);
  assert(!objs[2].destroyed);
  assert(objs[0].destroyed);
  assert(dctx.last_destroyed_id == 1ULL);

  /* Explicit evict of pinned cookie 3 removes it from lookup immediately but defers destroy. */
  assert(kido_vk_coh_cache_evict(&cache, 1ULL, 3ULL));
  assert(!kido_vk_coh_cache_evict(&cache, 1ULL, 3ULL));
  assert(kido_vk_coh_cache_lookup(&cache, 1ULL, 3ULL) == NULL);
  assert(!objs[2].destroyed);

  /* Re-inserting cookie 3 with a new buffer works while old i3 is still pinned. */
  kido_vk_coh_cache_item_t *i3_new = kido_vk_coh_cache_insert(
      &cache, 1ULL, 3ULL, 600u, 100u, 2400u, KIDO_SEAMLESS_DRM_FORMAT_ARGB8888, 0ULL, &objs[5]);
  assert(i3_new != NULL && i3_new != i3);
  assert(!objs[2].destroyed);

  /* Releasing the in-flight pin on old i3 now triggers destroy immediately. */
  kido_vk_coh_cache_item_release(&cache, i3);
  assert(objs[2].destroyed);
  assert(dctx.last_destroyed_id == 3ULL);

  kido_vk_coh_cache_destroy(&cache);
  assert(objs[3].destroyed && objs[4].destroyed && objs[5].destroyed);
  assert(dctx.destroy_count == 6u);

  /* Verify full 128-entry capacity + 129th LRU eviction. */
  memset(&dctx, 0, sizeof(dctx));
  assert(kido_vk_coh_cache_init(&cache, KIDO_SEAMLESS_MAX_CACHED_DMABUFS, fake_destroy_fn, &dctx));
  fake_dst_t full_objs[KIDO_SEAMLESS_MAX_CACHED_DMABUFS + 1u];
  for (size_t i = 0u; i <= KIDO_SEAMLESS_MAX_CACHED_DMABUFS; i++) {
    full_objs[i].id = (uint64_t)(i + 1u);
    full_objs[i].destroyed = false;
  }
  for (size_t i = 0u; i < KIDO_SEAMLESS_MAX_CACHED_DMABUFS; i++) {
    assert(kido_vk_coh_cache_insert(&cache, 1ULL, (uint64_t)(i + 1u), 64u, 64u, 256u,
                                    KIDO_SEAMLESS_DRM_FORMAT_ARGB8888, 0ULL, &full_objs[i]) != NULL);
  }
  assert(cache.count == KIDO_SEAMLESS_MAX_CACHED_DMABUFS);
  assert(dctx.destroy_count == 0u);
  assert(kido_vk_coh_cache_insert(&cache, 1ULL, 999ULL, 64u, 64u, 256u,
                                  KIDO_SEAMLESS_DRM_FORMAT_ARGB8888, 0ULL,
                                  &full_objs[KIDO_SEAMLESS_MAX_CACHED_DMABUFS]) != NULL);
  assert(cache.count == KIDO_SEAMLESS_MAX_CACHED_DMABUFS);
  assert(full_objs[0].destroyed);
  assert(dctx.destroy_count == 1u);
  kido_vk_coh_cache_destroy(&cache);
  assert(dctx.destroy_count == KIDO_SEAMLESS_MAX_CACHED_DMABUFS + 1u);
}

#if defined(__linux__)
static void test_dmabuf_fd_validation_rejects_non_dmabuf(void) {
  /* Reject pipes (ESPIPE on lseek) and regular files (ENOTTY on DMA_BUF_IOCTL_SYNC). */
  int pfd[2] = {-1, -1};
  assert(pipe2(pfd, O_CLOEXEC) == 0);
  uint64_t sz = 0ULL;
  assert(kido_vk_coh_validate_dmabuf_fd(pfd[0], &sz) == -EINVAL);
  close(pfd[0]);
  close(pfd[1]);

  char reg_path[128];
  snprintf(reg_path, sizeof(reg_path), "/tmp/kido-coh-reg-%ld.tmp", (long)getpid());
  int rfd = open(reg_path, O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0600);
  assert(rfd >= 0);
  assert(ftruncate(rfd, 4096) == 0);
  assert(kido_vk_coh_validate_dmabuf_fd(rfd, &sz) == -EINVAL);
  close(rfd);
  (void)unlink(reg_path);
}

static void test_unix_seqpacket_lock_peercred_and_scm_rights(void) {
  char sock_path[KIDO_SEAMLESS_SOCK_PATH_MAX];
  char lock_path[KIDO_SEAMLESS_LOCK_PATH_MAX];
  snprintf(sock_path, sizeof(sock_path), "/tmp/kido-coh-ut-%ld.sock", (long)getpid());
  snprintf(lock_path, sizeof(lock_path), "%s.lock", sock_path);
  (void)unlink(sock_path);
  (void)unlink(lock_path);

  /* Refuse to clobber a non-socket file. */
  int reg_fd = open(sock_path, O_CREAT | O_EXCL | O_RDWR, 0600);
  assert(reg_fd >= 0);
  close(reg_fd);
  kido_vk_coh_sock_t sock1;
  assert(kido_vk_coh_bind_socket_ex(sock_path, &sock1) == -EEXIST);
  assert(sock1.listen_fd < 0 && sock1.lock_fd < 0);
  assert(unlink(sock_path) == 0);
  (void)unlink(lock_path);

  /* Bind real SOCK_SEQPACKET with 0600 permissions + adjacent flock lockfile. */
  assert(kido_vk_coh_bind_socket_ex(sock_path, &sock1) == 0);
  assert(sock1.listen_fd >= 0 && sock1.lock_fd >= 0 && sock1.bound);
  struct stat st;
  assert(lstat(sock_path, &st) == 0);
  assert(S_ISSOCK(st.st_mode));
  assert((st.st_mode & 0777) == 0600);
  assert(st.st_dev == sock1.sock_dev && st.st_ino == sock1.sock_ino);

  /* Second bind on live socket must fail with -EADDRINUSE via flock without touching backlog. */
  kido_vk_coh_sock_t sock2;
  assert(kido_vk_coh_bind_socket_ex(sock_path, &sock2) == -EADDRINUSE);
  assert(sock2.listen_fd < 0 && sock2.lock_fd < 0);

  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

  /* Test SO_PEERCRED mismatch rejection. */
  int bad_cli = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
  assert(bad_cli >= 0);
  assert(connect(bad_cli, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) == 0);
  int srv_bad = -1;
  assert(kido_vk_coh_accept_client(sock1.listen_fd, geteuid() + 1u, &srv_bad) == -EACCES);
  assert(srv_bad < 0);
  close(bad_cli);

  /* Test SO_PEERCRED same-UID acceptance + SCM_RIGHTS FD_CLOEXEC + response framing. */
  int cli = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
  assert(cli >= 0);
  assert(connect(cli, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) == 0);
  int srv = -1;
  assert(kido_vk_coh_accept_client(sock1.listen_fd, geteuid(), &srv) == 0);
  assert(srv >= 0);
  assert(kido_vk_coh_check_peercred(srv, geteuid()));
  assert(!kido_vk_coh_check_peercred(srv, geteuid() + 1u));

  /* Send valid 72B request with 1 attached FD (pipe read end). */
  int pfd[2] = {-1, -1};
  assert(pipe2(pfd, O_CLOEXEC) == 0);

  kido_vk_coh_req_t tx_req;
  memset(&tx_req, 0, sizeof(tx_req));
  tx_req.magic = KIDO_SEAMLESS_MAGIC;
  tx_req.version = KIDO_SEAMLESS_VERSION;
  tx_req.op = KIDO_SEAMLESS_OP_BLIT_IOSURFACE;
  tx_req.seq = 1234u;
  tx_req.dmabuf_cookie = 77ULL;
  tx_req.dst_width = 320u;
  tx_req.dst_height = 240u;
  tx_req.dst_stride = 1280u;
  tx_req.drm_fourcc = KIDO_SEAMLESS_DRM_FORMAT_ARGB8888;
  tx_req.drm_modifier = KIDO_SEAMLESS_DRM_MOD_LINEAR;

  union {
    struct cmsghdr align;
    uint8_t buf[CMSG_SPACE(sizeof(int))];
  } ctrl;
  memset(&ctrl, 0, sizeof(ctrl));
  struct iovec iov = {.iov_base = &tx_req, .iov_len = sizeof(tx_req)};
  struct msghdr msg;
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1u;
  msg.msg_control = ctrl.buf;
  msg.msg_controllen = sizeof(ctrl.buf);
  struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
  cm->cmsg_level = SOL_SOCKET;
  cm->cmsg_type = SCM_RIGHTS;
  cm->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(cm), &pfd[0], sizeof(int));
  assert(sendmsg(cli, &msg, MSG_NOSIGNAL) == (ssize_t)sizeof(tx_req));

  kido_vk_coh_packet_t rx_pkt;
  int rx_fd = -1;
  assert(kido_vk_coh_recv_packet(srv, &rx_pkt, &rx_fd) == 1);
  assert(memcmp(&rx_pkt.base, &tx_req, sizeof(tx_req)) == 0);
  assert(rx_fd >= 0);
  assert((fcntl(rx_fd, F_GETFD) & FD_CLOEXEC) != 0);
  close(rx_fd);

  /* Reject packet with 2 attached FDs cleanly without leaking FDs. */
  union {
    struct cmsghdr align;
    uint8_t buf[CMSG_SPACE(sizeof(int) * 2u)];
  } ctrl2;
  memset(&ctrl2, 0, sizeof(ctrl2));
  msg.msg_control = ctrl2.buf;
  msg.msg_controllen = sizeof(ctrl2.buf);
  cm = CMSG_FIRSTHDR(&msg);
  cm->cmsg_level = SOL_SOCKET;
  cm->cmsg_type = SCM_RIGHTS;
  cm->cmsg_len = CMSG_LEN(sizeof(int) * 2u);
  memcpy(CMSG_DATA(cm), pfd, sizeof(int) * 2u);
  assert(sendmsg(cli, &msg, MSG_NOSIGNAL) == (ssize_t)sizeof(tx_req));
  rx_fd = -1;
  assert(kido_vk_coh_recv_packet(srv, &rx_pkt, &rx_fd) == -EINVAL);
  assert(rx_fd < 0);

  /* Reject truncated packet cleanly. */
  uint8_t tiny[16] = {0};
  assert(send(cli, tiny, sizeof(tiny), MSG_NOSIGNAL) == (ssize_t)sizeof(tiny));
  assert(kido_vk_coh_recv_packet(srv, &rx_pkt, &rx_fd) == -EINVAL);

  /* Send 32B response with 1 attached sync FD and verify receipt. */
  kido_vk_coh_resp_t tx_resp;
  kido_vk_coh_init_resp(&tx_resp, KIDO_SEAMLESS_OP_BLIT_IOSURFACE, 1234u, 0);
  tx_resp.src_width = 320u;
  tx_resp.src_height = 240u;
  tx_resp.blit_us = 180u;
  tx_resp.flags = KIDO_SEAMLESS_RESP_FLAG_HAS_SYNC_FD;
  assert(kido_vk_coh_send_resp(srv, &tx_resp, pfd[1]));

  kido_vk_coh_resp_t rx_resp;
  memset(&rx_resp, 0, sizeof(rx_resp));
  memset(&ctrl, 0, sizeof(ctrl));
  struct iovec riov = {.iov_base = &rx_resp, .iov_len = sizeof(rx_resp)};
  struct msghdr rmsg;
  memset(&rmsg, 0, sizeof(rmsg));
  rmsg.msg_iov = &riov;
  rmsg.msg_iovlen = 1u;
  rmsg.msg_control = ctrl.buf;
  rmsg.msg_controllen = sizeof(ctrl.buf);
  assert(recvmsg(cli, &rmsg, MSG_CMSG_CLOEXEC) == (ssize_t)sizeof(rx_resp));
  assert(memcmp(&rx_resp, &tx_resp, sizeof(tx_resp)) == 0);
  cm = CMSG_FIRSTHDR(&rmsg);
  assert(cm && cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS);
  int got_sync = -1;
  memcpy(&got_sync, CMSG_DATA(cm), sizeof(got_sync));
  assert(got_sync >= 0);
  assert((fcntl(got_sync, F_GETFD) & FD_CLOEXEC) != 0);
  close(got_sync);

  close(pfd[0]);
  close(pfd[1]);
  close(cli);
  close(srv);

  /* Close socket -> must unlink both socket and lockfile cleanly. */
  kido_vk_coh_close_socket(&sock1);
  assert(lstat(sock_path, &st) != 0 && errno == ENOENT);
  assert(lstat(lock_path, &st) != 0 && errno == ENOENT);

  /* Verify inode-checked unlink: replacing socket externally must NOT unlink replacement. */
  kido_vk_coh_sock_t sock_a;
  assert(kido_vk_coh_bind_socket_ex(sock_path, &sock_a) == 0);
  assert(unlink(sock_path) == 0);
  int decoy_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
  assert(decoy_fd >= 0);
  assert(bind(decoy_fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) == 0);
  struct stat decoy_st;
  assert(lstat(sock_path, &decoy_st) == 0);
  assert(decoy_st.st_ino != sock_a.sock_ino);
  kido_vk_coh_close_socket(&sock_a);
  struct stat after_st;
  assert(lstat(sock_path, &after_st) == 0 && after_st.st_ino == decoy_st.st_ino);
  close(decoy_fd);

  /* Stale socket (closed decoy_fd without unlink) recovers cleanly on fresh bind. */
  /* First verify fail-closed probe under EMFILE: must NOT unlink existing socket. */
  pid_t emfile_pid = fork();
  assert(emfile_pid >= 0);
  if (emfile_pid == 0) {
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0) _exit(10);
    /* Allow exactly 1 free FD for lock_fd so the subsequent probe socket() hits EMFILE. */
    int open_fds[64];
    int n_open = 0;
    struct rlimit tight = {.rlim_cur = 32u, .rlim_max = rl.rlim_max};
    if (setrlimit(RLIMIT_NOFILE, &tight) != 0) _exit(11);
    while (n_open < 64) {
      int dfd = dup(0);
      if (dfd < 0) break;
      open_fds[n_open++] = dfd;
    }
    if (n_open < 1) _exit(12);
    /* Free 1 slot so acquire_socket_lock() succeeds and probe socket() hits EMFILE. */
    close(open_fds[--n_open]);
    kido_vk_coh_sock_t fail_sock;
    int frc = kido_vk_coh_bind_socket_ex(sock_path, &fail_sock);
    if (frc != -EMFILE) _exit(13);
    struct stat still_st;
    if (lstat(sock_path, &still_st) != 0 || !S_ISSOCK(still_st.st_mode)) _exit(14);
    _exit(0);
  }
  int wstatus = 0;
  assert(waitpid(emfile_pid, &wstatus, 0) == emfile_pid);
  assert(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
  assert(lstat(sock_path, &after_st) == 0 && after_st.st_ino == decoy_st.st_ino);

  kido_vk_coh_sock_t sock_b;
  assert(kido_vk_coh_bind_socket_ex(sock_path, &sock_b) == 0);
  kido_vk_coh_close_socket(&sock_b);
  assert(lstat(sock_path, &st) != 0 && errno == ENOENT);
  assert(lstat(lock_path, &st) != 0 && errno == ENOENT);
}
#endif

int main(void) {
  test_wire_layout_and_validation();
  test_crop_bounds();
  test_slot_saturation_nonblocking();
  test_lru_cache_client_isolation_and_deferred_destroy();
#if defined(__linux__)
  test_dmabuf_fd_validation_rejects_non_dmabuf();
  test_unix_seqpacket_lock_peercred_and_scm_rights();
#endif
  printf("vk_seamless_test: PASS\n");
  return 0;
}
