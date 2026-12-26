/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kmtl_surface.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

static uint32_t gReleaseCount = 0;
static uint32_t gDroppedTexCount = 0;

static void on_surface_release(kmtl_surface_t *s) {
  if (s->user_data) {
    free(s->user_data);
    s->user_data = NULL;
  }
  gReleaseCount++;
}

static void on_drop_tex(uint64_t tex_handle, void *ctx) {
  uint64_t *sum = (uint64_t *)ctx;
  *sum += tex_handle;
  gDroppedTexCount++;
}

int main(void) {
  /* 1. Display size parser bounds & syntax validation. */
  uint32_t w = 0, h = 0;
  assert(kmtl_display_parse_size("1280x720", &w, &h) && w == 1280 && h == 720);
  assert(kmtl_display_parse_size("960X640", &w, &h) && w == 960 && h == 640);
  assert(kmtl_display_parse_size("64x64", &w, &h) && w == 64 && h == 64);
  assert(kmtl_display_parse_size("7680x4320", &w, &h) && w == 7680 && h == 4320);
  assert(kmtl_display_parse_size("16384x16384", &w, &h) && w == 16384 && h == 16384);
  assert(!kmtl_display_parse_size("", &w, &h));
  assert(!kmtl_display_parse_size("63x64", &w, &h));
  assert(!kmtl_display_parse_size("16385x720", &w, &h));
  assert(!kmtl_display_parse_size("1280", &w, &h));
  assert(!kmtl_display_parse_size("1280x", &w, &h));
  assert(!kmtl_display_parse_size("x720", &w, &h));
  assert(!kmtl_display_parse_size("1280x720x2", &w, &h));
  assert(!kmtl_display_parse_size("-100x200", &w, &h));
  assert(!kmtl_display_parse_size("1280x720 ", &w, &h));

  /* 2. Pixel format & drawable count clamping. */
  assert(kmtl_surface_valid_pixel_format(80));  /* BGRA8Unorm */
  assert(kmtl_surface_valid_pixel_format(81));  /* BGRA8Unorm_sRGB */
  assert(kmtl_surface_valid_pixel_format(70));  /* RGBA8Unorm */
  assert(kmtl_surface_valid_pixel_format(115)); /* RGBA16Float */
  assert(kmtl_surface_valid_pixel_format(552)); /* BGRA10_XR */
  assert(kmtl_surface_valid_pixel_format(553)); /* BGRA10_XR_sRGB */
  assert(kmtl_surface_valid_pixel_format(554)); /* BGR10_XR */
  assert(kmtl_surface_valid_pixel_format(555)); /* BGR10_XR_sRGB */
  assert(!kmtl_surface_valid_pixel_format(0));
  assert(!kmtl_surface_valid_pixel_format(252)); /* Depth32Float */
  assert(kmtl_surface_clamp_drawable_count(0) == 3);
  assert(kmtl_surface_clamp_drawable_count(1) == 2);
  assert(kmtl_surface_clamp_drawable_count(2) == 2);
  assert(kmtl_surface_clamp_drawable_count(3) == 3);
  assert(kmtl_surface_clamp_drawable_count(99) == KMTL_MAX_SWAPCHAIN_DRAWABLES);

  /* 3. Surface creation, triple-buffered acquire/present/complete, and discard. */
  kmtl_surface_table_t tbl;
  assert(kmtl_surface_table_init(&tbl, on_surface_release));

  uint64_t texes[3] = {101, 102, 103};
  kmtl_surface_t *s = kmtl_surface_create(&tbl, 10, 1, 960, 640, 80, 3, true, true, texes);
  assert(s != NULL);
  s->user_data = malloc(16);
  assert(kmtl_surface_find(&tbl, 10, 1) == s);
  assert(kmtl_surface_find(&tbl, 10, 2) == NULL); /* Cross-client isolation */

  uint32_t s0 = 0, s1 = 0, s2 = 0, sx = 0;
  uint64_t d0 = 0, d1 = 0, d2 = 0, dx = 0;
  uint64_t t0 = 0, t1 = 0, t2 = 0, tx = 0;
  assert(kmtl_surface_acquire(s, &s0, &d0, &t0) && s0 == 0 && t0 == 101);
  assert(kmtl_surface_acquire(s, &s1, &d1, &t1) && s1 == 1 && t1 == 102);
  assert(kmtl_surface_acquire(s, &s2, &d2, &t2) && s2 == 2 && t2 == 103);
  /* Ring full: 4th acquire returns false until a slot completes or is discarded. */
  assert(!kmtl_surface_acquire(s, &sx, &dx, &tx));
  assert(!kmtl_surface_has_presenting(s));

  /* Discard d2 -> slot 2 immediately reusable. */
  assert(kmtl_surface_discard(s, d2));
  assert(!kmtl_surface_discard(s, d2)); /* Double discard rejected */
  assert(kmtl_surface_acquire(s, &s2, &d2, &t2) && s2 == 2 && t2 == 103);

  /* Begin present on d0 and d1. */
  uint32_t g0 = 0, g1 = 0;
  assert(kmtl_surface_begin_present(s, d0, &s0, &t0, &g0) && s0 == 0 && t0 == 101 && g0 == 1);
  assert(!kmtl_surface_begin_present(s, d0, &s0, &t0, &g0)); /* Already presenting */
  assert(kmtl_surface_has_presenting(s));
  assert(kmtl_surface_begin_present(s, d1, &s1, &t1, &g1) && s1 == 1 && t1 == 102 && g1 == 1);

  /* Finish present on d0 -> frees slot 0. */
  assert(kmtl_surface_finish_present(s, s0, g0));
  assert(!kmtl_surface_finish_present(s, s0, g0)); /* Already free */
  assert(kmtl_surface_acquire(s, &sx, &dx, &tx) && sx == 0 && tx == 101);

  /* 4. Reconfigure (resize to double-buffered 1280x720) bumps generation. */
  uint64_t newTex[2] = {201, 202};
  uint64_t oldTex[KMTL_MAX_SWAPCHAIN_DRAWABLES] = {0};
  uint32_t oldN = 0;
  assert(kmtl_surface_reconfigure(s, 1280, 720, 80, 2, false, false, newTex, oldTex, &oldN));
  assert(oldN == 3 && oldTex[0] == 101 && oldTex[1] == 102 && oldTex[2] == 103);
  assert(s->generation == 2);
  /* Stale completion from gen 1 must be safely ignored. */
  assert(!kmtl_surface_finish_present(s, s1, g1));
  /* Metadata-only toggle of display_sync succeeds without rebuilding swapchain. */
  assert(kmtl_surface_reconfigure(s, 1280, 720, 80, 2, false, true, NULL, NULL, NULL));
  assert(s->display_sync == true);

  /* 5. Client close drops all surfaces & textures cleanly without leaks (ASan). */
  uint64_t tex2[2] = {301, 302};
  kmtl_surface_t *sClient2 = kmtl_surface_create(&tbl, 20, 2, 640, 480, 70, 2, true, true, tex2);
  assert(sClient2 != NULL);
  sClient2->user_data = malloc(32);

  uint64_t droppedSum = 0;
  gDroppedTexCount = 0;
  kmtl_surface_close_client(&tbl, 1, on_drop_tex, &droppedSum);
  assert(gDroppedTexCount == 2 && droppedSum == (201 + 202));
  assert(kmtl_surface_count_client(&tbl, 1) == 0);
  assert(kmtl_surface_count_client(&tbl, 2) == 1);

  uint64_t destTex[KMTL_MAX_SWAPCHAIN_DRAWABLES] = {0};
  uint32_t destN = 0;
  assert(kmtl_surface_destroy(&tbl, 20, 2, destTex, &destN));
  assert(destN == 2 && destTex[0] == 301 && destTex[1] == 302);
  assert(gReleaseCount == 2);

  /* 6a. Unlimited OSS default: >16 surfaces per client grow dynamically on heap. */
  assert(tbl.max_per_client == 0);
  const uint32_t uncapCount = 64;
  for (uint32_t i = 0; i < uncapCount; i++) {
    uint64_t tt[2] = {1000 + i * 2, 1001 + i * 2};
    assert(kmtl_surface_create(&tbl, 500 + i, 9, 256, 256, 80, 2, true, true, tt) != NULL);
  }
  assert(kmtl_surface_count_client(&tbl, 9) == uncapCount);

  /* 6b. Explicit per-client quota cap enforcement, then restore unlimited default. */
  kmtl_surface_table_set_quota(&tbl, KMTL_MAX_SURFACES_PER_CLIENT);
  for (uint32_t i = 0; i < KMTL_MAX_SURFACES_PER_CLIENT; i++) {
    uint64_t tt[2] = {2000 + i * 2, 2001 + i * 2};
    assert(kmtl_surface_create(&tbl, 600 + i, 10, 256, 256, 80, 2, true, true, tt) != NULL);
  }
  uint64_t extra[2] = {9001, 9002};
  assert(kmtl_surface_create(&tbl, 999, 10, 256, 256, 80, 2, true, true, extra) == NULL);
  kmtl_surface_table_set_quota(&tbl, 0);
  assert(kmtl_surface_create(&tbl, 999, 10, 256, 256, 80, 2, true, true, extra) != NULL);
  assert(kmtl_surface_count_client(&tbl, 10) == KMTL_MAX_SURFACES_PER_CLIENT + 1);

  /* 7. Exact surface restore preserving generation, cursor, and acquired drawables. */
  kmtl_surface_t snapSurf = {0};
  snapSurf.handle = 777;
  snapSurf.client_id = 11;
  snapSurf.width = 800;
  snapSurf.height = 600;
  snapSurf.pixel_format = 80;
  snapSurf.drawable_count = 3;
  snapSurf.framebuffer_only = true;
  snapSurf.display_sync = false;
  snapSurf.generation = 5;
  snapSurf.next_drawable_id = 42;
  snapSurf.cursor = 2;
  snapSurf.slots[0] = (kmtl_swap_slot_t){.tex_handle = 7001, .drawable_id = 41, .state = KMTL_SWAP_SLOT_ACQUIRED, .generation = 5};
  snapSurf.slots[1] = (kmtl_swap_slot_t){.tex_handle = 7002, .drawable_id = 42, .state = KMTL_SWAP_SLOT_PRESENTING, .generation = 5};
  snapSurf.slots[2] = (kmtl_swap_slot_t){.tex_handle = 7003, .drawable_id = 0, .state = KMTL_SWAP_SLOT_FREE, .generation = 5};
  kmtl_surface_t *restored = kmtl_surface_restore(&tbl, &snapSurf);
  assert(restored != NULL);
  assert(restored->generation == 5 && restored->next_drawable_id == 42 && restored->cursor == 2);
  assert(restored->slots[0].state == KMTL_SWAP_SLOT_ACQUIRED && restored->slots[0].drawable_id == 41);
  assert(restored->slots[1].state == KMTL_SWAP_SLOT_FREE && restored->slots[1].drawable_id == 0);
  assert(restored->slots[2].state == KMTL_SWAP_SLOT_FREE);
  uint32_t rSlot = 0;
  uint64_t rTex = 0;
  assert(kmtl_surface_validate_present(restored, 41, &rSlot, &rTex) && rSlot == 0 && rTex == 7001);

  kmtl_surface_table_destroy(&tbl);
  assert(gReleaseCount == 2 + uncapCount + (KMTL_MAX_SURFACES_PER_CLIENT + 1) + 1);

  printf("kmtl_surface_test: PASS\n");
  return 0;
}
