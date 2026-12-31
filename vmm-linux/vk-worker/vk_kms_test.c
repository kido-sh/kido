/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "vk_kms.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_kms_spec_parsing(void) {
  kido_vk_kms_spec_t s;

  assert(kido_vk_kms_parse_spec("auto", &s));
  assert(s.auto_card && s.card_path[0] == '\0' && s.connector[0] == '\0' && s.width == 0u && s.refresh_hz == 0u);

  assert(kido_vk_kms_parse_spec("auto:1920x1080@120", &s));
  assert(s.auto_card && s.connector[0] == '\0' && s.width == 1920u && s.height == 1080u && s.refresh_hz == 120u);

  assert(kido_vk_kms_parse_spec("auto:DP-4:2560x1440@120", &s));
  assert(s.auto_card && strcmp(s.connector, "DP-4") == 0 && s.width == 2560u && s.height == 1440u &&
         s.refresh_hz == 120u);

  assert(kido_vk_kms_parse_spec("/dev/dri/card4", &s));
  assert(!s.auto_card && strcmp(s.card_path, "/dev/dri/card4") == 0 && s.connector[0] == '\0');

  assert(kido_vk_kms_parse_spec("card4:DP-4:1920x1080@120", &s));
  assert(!s.auto_card && strcmp(s.card_path, "/dev/dri/card4") == 0 &&
         strcmp(s.connector, "DP-4") == 0 && s.width == 1920u && s.height == 1080u && s.refresh_hz == 120u);

  assert(kido_vk_kms_parse_spec("/dev/dri/card4:DP-4:3840x2160", &s));
  assert(!s.auto_card && strcmp(s.card_path, "/dev/dri/card4") == 0 &&
         strcmp(s.connector, "DP-4") == 0 && s.width == 3840u && s.height == 2160u && s.refresh_hz == 0u);

  assert(kido_vk_kms_parse_spec("/dev/dri/card0:HDMI-A-1", &s));
  assert(!s.auto_card && strcmp(s.card_path, "/dev/dri/card0") == 0 && strcmp(s.connector, "HDMI-A-1") == 0);

  /* Reject malformed / unsafe specs. */
  assert(!kido_vk_kms_parse_spec(NULL, &s));
  assert(!kido_vk_kms_parse_spec("", &s));
  assert(!kido_vk_kms_parse_spec("/etc/passwd", &s));
  assert(!kido_vk_kms_parse_spec("/dev/dri/../card0", &s));
  assert(!kido_vk_kms_parse_spec("/dev/dri/card999", &s));
  assert(!kido_vk_kms_parse_spec("card4:DP/4", &s));
  assert(!kido_vk_kms_parse_spec("card4:DP-4:32x32@60", &s));
  assert(!kido_vk_kms_parse_spec("card4:DP-4:1920x1080@0", &s));
  assert(!kido_vk_kms_parse_spec("card4:DP-4:1920x1080@60:extra", &s));
  printf("[PASS] test_kms_spec_parsing\n");
}

static void test_kms_mode_selection(void) {
  const kido_vk_kms_mode_t modes[] = {
      {3840u, 2160u, 60u, KIDO_KMS_MODE_TYPE_PREFERRED},
      {2560u, 1440u, 120u, 0u},
      {2560u, 1440u, 60u, 0u},
      {1920u, 1080u, 60u, 0u},
      {1920u, 1080u, 120u, 0u},
  };
  const size_t n = sizeof(modes) / sizeof(modes[0]);
  kido_vk_kms_spec_t s;

  /* Auto picks preferred native 4K60 mode. */
  assert(kido_vk_kms_parse_spec("auto", &s));
  assert(kido_vk_kms_select_mode(modes, n, &s) == 0);

  /* Explicit 1920x1080@120 picks index 4 over 1920x1080@60. */
  assert(kido_vk_kms_parse_spec("card4:DP-4:1920x1080@120", &s));
  assert(kido_vk_kms_select_mode(modes, n, &s) == 4);

  /* Explicit 2560x1440 (no Hz) prefers higher refresh (120 Hz over 60 Hz). */
  assert(kido_vk_kms_parse_spec("card4:DP-4:2560x1440", &s));
  assert(kido_vk_kms_select_mode(modes, n, &s) == 1);

  /* Explicit 1920x1080@60 picks index 3. */
  assert(kido_vk_kms_parse_spec("card4:DP-4:1920x1080@60", &s));
  assert(kido_vk_kms_select_mode(modes, n, &s) == 3);

  /* Empty mode list fails closed. */
  assert(kido_vk_kms_select_mode(modes, 0u, &s) == -1);
  assert(kido_vk_kms_select_mode(NULL, n, &s) == -1);
  printf("[PASS] test_kms_mode_selection\n");
}

static void test_kms_triple_buffer_ring(void) {
  kido_vk_kms_ring_t r;
  kido_vk_kms_ring_init(&r);

  /* First flip (sync modeset) puts slot 0 on screen immediately. */
  int s0 = kido_vk_kms_ring_acquire(&r);
  assert(s0 == 0);
  assert(kido_vk_kms_ring_mark_pending(&r, (uint32_t)s0, true));
  assert(r.has_on_screen && r.on_screen_slot == 0u);
  assert(!r.has_pending);
  assert(r.state[0] == KIDO_KMS_SLOT_ON_SCREEN);
  assert(r.flips_submitted == 1u && r.flips_completed == 1u);

  /* Second flip (non-blocking page flip) acquires slot 1 and marks PENDING. */
  int s1 = kido_vk_kms_ring_acquire(&r);
  assert(s1 == 1);
  assert(kido_vk_kms_ring_mark_pending(&r, (uint32_t)s1, false));
  assert(r.has_pending && r.pending_slot == 1u);
  assert(r.state[0] == KIDO_KMS_SLOT_ON_SCREEN);
  assert(r.state[1] == KIDO_KMS_SLOT_PENDING);
  assert(r.state[2] == KIDO_KMS_SLOT_FREE);

  /* Cannot submit another pending flip while slot 1 is still pending. */
  int s2 = kido_vk_kms_ring_acquire(&r);
  assert(s2 == 2);
  assert(!kido_vk_kms_ring_mark_pending(&r, (uint32_t)s2, false));

  /* Completing wrong slot fails closed. */
  assert(!kido_vk_kms_ring_complete_flip(&r, 0u));
  assert(!kido_vk_kms_ring_complete_flip(&r, 2u));

  /* Completing slot 1 frees slot 0 and puts slot 1 on screen. */
  assert(kido_vk_kms_ring_complete_flip(&r, 1u));
  assert(!r.has_pending);
  assert(r.state[0] == KIDO_KMS_SLOT_FREE);
  assert(r.state[1] == KIDO_KMS_SLOT_ON_SCREEN);
  assert(r.state[2] == KIDO_KMS_SLOT_FREE);
  assert(r.flips_completed == 2u);

  /* Abort pending cleanly returns slot to FREE. */
  assert(kido_vk_kms_ring_mark_pending(&r, 2u, false));
  kido_vk_kms_ring_abort_pending(&r, 2u);
  assert(!r.has_pending && r.state[2] == KIDO_KMS_SLOT_FREE);

  /* Run 30 consecutive flips verifying rotation across all 3 slots without colliding on-screen. */
  for (uint32_t i = 0u; i < 30u; i++) {
    int s = kido_vk_kms_ring_acquire(&r);
    assert(s >= 0 && (uint32_t)s != r.on_screen_slot);
    assert(kido_vk_kms_ring_mark_pending(&r, (uint32_t)s, false));
    assert(kido_vk_kms_ring_complete_flip(&r, (uint32_t)s));
    assert(r.on_screen_slot == (uint32_t)s);
  }
  assert(r.flips_completed == 32u);
  printf("[PASS] test_kms_triple_buffer_ring\n");
}

typedef struct {
  uint32_t ref_count;
  uint32_t freed_count;
} fake_backing_t;

static void fake_backing_release(void *backing, void *ctx) {
  uint32_t *total_releases = (uint32_t *)ctx;
  fake_backing_t *bk = (fake_backing_t *)backing;
  assert(bk != NULL);
  assert(bk->ref_count > 0u);
  bk->ref_count--;
  if (bk->ref_count == 0u) bk->freed_count++;
  if (total_releases) (*total_releases)++;
}

static void test_kms_slot_backing_ref_lifecycle(void) {
  uint32_t total_releases = 0u;
  kido_vk_kms_slot_refs_t sr;
  kido_vk_kms_slot_refs_init(&sr, fake_backing_release, &total_releases);

  fake_backing_t bk0 = {.ref_count = 1u, .freed_count = 0u};
  fake_backing_t bk1 = {.ref_count = 1u, .freed_count = 0u};
  fake_backing_t bk2 = {.ref_count = 1u, .freed_count = 0u};

  /* Bind bk0 to slot 0 while KMS blit is in flight, then guest destroys texture immediately. */
  bk0.ref_count++;
  kido_vk_kms_slot_refs_bind(&sr, 0u, &bk0);
  fake_backing_release(&bk0, NULL); /* guest drops its texture ref */
  assert(bk0.ref_count == 1u && bk0.freed_count == 0u);

  /* Fence retires on slot 0 -> bk0 is freed cleanly. */
  kido_vk_kms_slot_refs_release(&sr, 0u);
  assert(bk0.ref_count == 0u && bk0.freed_count == 1u);
  assert(total_releases == 1u);

  /* Double release on already-empty slot is a safe no-op. */
  kido_vk_kms_slot_refs_release(&sr, 0u);
  assert(total_releases == 1u);

  /* Binding a new backing to an occupied slot releases the previous backing first. */
  bk1.ref_count++;
  kido_vk_kms_slot_refs_bind(&sr, 1u, &bk1);
  fake_backing_release(&bk1, NULL); /* guest resizes/destroys bk1 mid-flight */
  assert(bk1.ref_count == 1u && bk1.freed_count == 0u);

  bk2.ref_count++;
  kido_vk_kms_slot_refs_bind(&sr, 1u, &bk2);
  assert(bk1.ref_count == 0u && bk1.freed_count == 1u);
  assert(bk2.ref_count == 2u && bk2.freed_count == 0u);

  /* Shutdown drains all remaining slots via release_all. */
  fake_backing_release(&bk2, NULL);
  assert(bk2.ref_count == 1u && bk2.freed_count == 0u);
  kido_vk_kms_slot_refs_release_all(&sr);
  assert(bk2.ref_count == 0u && bk2.freed_count == 1u);
  assert(total_releases == 3u);

  /* Out-of-range slot index drops backing immediately instead of leaking. */
  fake_backing_t bk_oob = {.ref_count = 1u, .freed_count = 0u};
  kido_vk_kms_slot_refs_bind(&sr, KIDO_KMS_SLOTS, &bk_oob);
  assert(bk_oob.ref_count == 0u && bk_oob.freed_count == 1u);
  assert(total_releases == 4u);

  printf("[PASS] test_kms_slot_backing_ref_lifecycle\n");
}

static void write_u32_le(uint8_t *p, uint32_t v) {
  memcpy(p, &v, sizeof(v));
}

static void write_u64_le(uint8_t *p, uint64_t v) {
  memcpy(p, &v, sizeof(v));
}

static void test_kms_in_formats_parsing(void) {
  const uint64_t mod_afbc_a = 0x0800000000000001ULL;
  const uint64_t mod_afbc_sparse = 0x0800000000000041ULL;
  const uint64_t mod_afbc_wide = 0x0800000000000051ULL;

  /* Build a valid multi-format / multi-modifier blob with >64 formats to test offset=64. */
  uint8_t blob[24u + 66u * 4u + 5u * 24u];
  memset(blob, 0, sizeof(blob));
  const uint32_t fmt_off = 24u;
  const uint32_t mod_off = 24u + 66u * 4u;

  write_u32_le(blob + 0u, 1u);     /* version = FORMAT_BLOB_CURRENT */
  write_u32_le(blob + 4u, 0u);     /* flags */
  write_u32_le(blob + 8u, 66u);    /* count_formats */
  write_u32_le(blob + 12u, fmt_off);
  write_u32_le(blob + 16u, 5u);    /* count_modifiers */
  write_u32_le(blob + 20u, mod_off);

  for (uint32_t i = 0u; i < 66u; i++) {
    write_u32_le(blob + fmt_off + i * 4u, 0x30303000u + i);
  }
  /* Index 1: XR24, Index 65 (offset 64, bit 1): AR24 */
  write_u32_le(blob + fmt_off + 1u * 4u, KIDO_KMS_FORMAT_XRGB8888);
  write_u32_le(blob + fmt_off + 65u * 4u, KIDO_KMS_FORMAT_ARGB8888);

  /* Entry 0: mod_afbc_a for fmt 1 (XR24) */
  write_u64_le(blob + mod_off + 0u * 24u + 0u, 1ULL << 1);
  write_u32_le(blob + mod_off + 0u * 24u + 8u, 0u);
  write_u64_le(blob + mod_off + 0u * 24u + 16u, mod_afbc_a);

  /* Entry 1: mod_afbc_sparse for fmt 1 (XR24) */
  write_u64_le(blob + mod_off + 1u * 24u + 0u, 1ULL << 1);
  write_u32_le(blob + mod_off + 1u * 24u + 8u, 0u);
  write_u64_le(blob + mod_off + 1u * 24u + 16u, mod_afbc_sparse);

  /* Entry 2: duplicate mod_afbc_sparse for fmt 1 (must deduplicate) */
  write_u64_le(blob + mod_off + 2u * 24u + 0u, 1ULL << 1);
  write_u32_le(blob + mod_off + 2u * 24u + 8u, 0u);
  write_u64_le(blob + mod_off + 2u * 24u + 16u, mod_afbc_sparse);

  /* Entry 3: DRM_FORMAT_MOD_INVALID for fmt 1 (must be ignored) */
  write_u64_le(blob + mod_off + 3u * 24u + 0u, 1ULL << 1);
  write_u32_le(blob + mod_off + 3u * 24u + 8u, 0u);
  write_u64_le(blob + mod_off + 3u * 24u + 16u, KIDO_KMS_MOD_INVALID);

  /* Entry 4: mod_afbc_wide for fmt 65 (AR24, offset=64, bit=1) */
  write_u64_le(blob + mod_off + 4u * 24u + 0u, 1ULL << 1);
  write_u32_le(blob + mod_off + 4u * 24u + 8u, 64u);
  write_u64_le(blob + mod_off + 4u * 24u + 16u, mod_afbc_wide);

  uint64_t mods[KIDO_KMS_MAX_MODIFIERS];
  size_t count = 99u;
  assert(kido_vk_kms_parse_in_formats(blob, sizeof(blob), KIDO_KMS_FORMAT_XRGB8888,
                                      mods, KIDO_KMS_MAX_MODIFIERS, &count));
  assert(count == 2u);
  assert(mods[0] == mod_afbc_a && mods[1] == mod_afbc_sparse);

  assert(kido_vk_kms_parse_in_formats(blob, sizeof(blob), KIDO_KMS_FORMAT_ARGB8888,
                                      mods, KIDO_KMS_MAX_MODIFIERS, &count));
  assert(count == 1u);
  assert(mods[0] == mod_afbc_wide);

  /* Well-formed blob without requested fourcc returns true with count == 0. */
  assert(kido_vk_kms_parse_in_formats(blob, sizeof(blob), 0x34325242u,
                                      mods, KIDO_KMS_MAX_MODIFIERS, &count));
  assert(count == 0u);

  /* Truncated by 1 byte must be rejected. */
  assert(!kido_vk_kms_parse_in_formats(blob, sizeof(blob) - 1u, KIDO_KMS_FORMAT_XRGB8888,
                                       mods, KIDO_KMS_MAX_MODIFIERS, &count));

  /* Null / undersized header rejected. */
  assert(!kido_vk_kms_parse_in_formats(NULL, sizeof(blob), KIDO_KMS_FORMAT_XRGB8888,
                                       mods, KIDO_KMS_MAX_MODIFIERS, &count));
  assert(!kido_vk_kms_parse_in_formats(blob, 23u, KIDO_KMS_FORMAT_XRGB8888,
                                       mods, KIDO_KMS_MAX_MODIFIERS, &count));

  /* Bad version rejected. */
  uint8_t bad[sizeof(blob)];
  memcpy(bad, blob, sizeof(blob));
  write_u32_le(bad + 0u, 2u);
  assert(!kido_vk_kms_parse_in_formats(bad, sizeof(bad), KIDO_KMS_FORMAT_XRGB8888,
                                       mods, KIDO_KMS_MAX_MODIFIERS, &count));

  /* formats_offset pointing inside header rejected. */
  memcpy(bad, blob, sizeof(blob));
  write_u32_le(bad + 12u, 16u);
  assert(!kido_vk_kms_parse_in_formats(bad, sizeof(bad), KIDO_KMS_FORMAT_XRGB8888,
                                       mods, KIDO_KMS_MAX_MODIFIERS, &count));

  /* Integer-overflow count_formats rejected. */
  memcpy(bad, blob, sizeof(blob));
  write_u32_le(bad + 8u, 0x40000001u);
  assert(!kido_vk_kms_parse_in_formats(bad, sizeof(bad), KIDO_KMS_FORMAT_XRGB8888,
                                       mods, KIDO_KMS_MAX_MODIFIERS, &count));

  /* Integer-overflow count_modifiers rejected. */
  memcpy(bad, blob, sizeof(blob));
  write_u32_le(bad + 16u, 0x20000000u);
  assert(!kido_vk_kms_parse_in_formats(bad, sizeof(bad), KIDO_KMS_FORMAT_XRGB8888,
                                       mods, KIDO_KMS_MAX_MODIFIERS, &count));

  printf("[PASS] test_kms_in_formats_parsing\n");
}

static void test_kms_modifier_intersection(void) {
  const uint64_t mod_afbc_a = 0x0800000000000001ULL;
  const uint64_t mod_afbc_sparse = 0x0800000000000041ULL;
  const uint64_t mod_afbc_other = 0x0800000000000051ULL;
  kido_vk_kms_mod_choice_t choice;

  /* 1. Prefer LINEAR when both DRM plane and Vulkan support LINEAR + compressed. */
  const uint64_t drm_both[] = {mod_afbc_sparse, KIDO_KMS_MOD_LINEAR};
  const kido_vk_kms_vk_mod_t vk_both[] = {
      {mod_afbc_sparse, true, true, true},
      {KIDO_KMS_MOD_LINEAR, true, true, true},
  };
  assert(kido_vk_kms_intersect_modifiers(drm_both, 2u, vk_both, 2u, true, true, &choice));
  assert(choice.prefer_linear && choice.use_dumb_import && choice.all_blit_dst);
  assert(choice.count == 1u && choice.modifiers[0] == KIDO_KMS_MOD_LINEAR);

  /* 2. Import-only LINEAR (no export, DUMB import enabled) selects LINEAR + DUMB import. */
  const kido_vk_kms_vk_mod_t vk_import_only[] = {
      {KIDO_KMS_MOD_LINEAR, false, true, true},
  };
  assert(kido_vk_kms_intersect_modifiers(drm_both, 2u, vk_import_only, 1u, false, true, &choice));
  assert(choice.prefer_linear && choice.use_dumb_import && choice.count == 1u);
  assert(choice.modifiers[0] == KIDO_KMS_MOD_LINEAR);

  /* 3. Compressed-only primary plane (no LINEAR) selects shared exportable AFBC. */
  const uint64_t drm_afbc_only[] = {mod_afbc_a, mod_afbc_sparse, mod_afbc_other};
  const kido_vk_kms_vk_mod_t vk_afbc[] = {
      {KIDO_KMS_MOD_LINEAR, true, true, true},
      {mod_afbc_sparse, true, true, true},
  };
  assert(kido_vk_kms_intersect_modifiers(drm_afbc_only, 3u, vk_afbc, 2u, true, true, &choice));
  assert(!choice.prefer_linear && !choice.use_dumb_import && choice.all_blit_dst);
  assert(choice.count == 1u && choice.modifiers[0] == mod_afbc_sparse);

  /* 4. Prefer blit-capable shared non-linear modifiers over non-blit ones. */
  const kido_vk_kms_vk_mod_t vk_mixed_blit[] = {
      {mod_afbc_a, true, true, false},
      {mod_afbc_sparse, true, true, true},
  };
  assert(kido_vk_kms_intersect_modifiers(drm_afbc_only, 3u, vk_mixed_blit, 2u, true, true, &choice));
  assert(!choice.prefer_linear && choice.all_blit_dst);
  assert(choice.count == 1u && choice.modifiers[0] == mod_afbc_sparse);

  /* 5. Non-blit shared non-linear modifier still succeeds with all_blit_dst=false. */
  const kido_vk_kms_vk_mod_t vk_no_blit[] = {
      {mod_afbc_a, true, true, false},
  };
  assert(kido_vk_kms_intersect_modifiers(drm_afbc_only, 3u, vk_no_blit, 1u, true, true, &choice));
  assert(!choice.prefer_linear && !choice.all_blit_dst);
  assert(choice.count == 1u && choice.modifiers[0] == mod_afbc_a);

  /* 6. Non-linear import-only modifier (cannot export) fails intersection so overlay fallback runs. */
  const kido_vk_kms_vk_mod_t vk_afbc_no_export[] = {
      {mod_afbc_sparse, false, true, true},
  };
  assert(!kido_vk_kms_intersect_modifiers(drm_afbc_only, 3u, vk_afbc_no_export, 1u, true, true, &choice));
  assert(!kido_vk_kms_intersect_modifiers(drm_afbc_only, 3u, vk_afbc, 2u, false, true, &choice));

  /* 7. Empty / disjoint sets fail closed. */
  const uint64_t drm_disjoint[] = {mod_afbc_other};
  assert(!kido_vk_kms_intersect_modifiers(drm_disjoint, 1u, vk_afbc, 2u, true, true, &choice));
  assert(!kido_vk_kms_intersect_modifiers(NULL, 0u, vk_afbc, 2u, true, true, &choice));
  assert(!kido_vk_kms_intersect_modifiers(drm_afbc_only, 3u, NULL, 0u, true, true, &choice));

  printf("[PASS] test_kms_modifier_intersection\n");
}

static void test_kms_exact_copy_predicate(void) {
  assert(kido_vk_kms_can_exact_copy(3840u, 2160u, 3840u, 2160u, true));
  assert(!kido_vk_kms_can_exact_copy(3840u, 2160u, 3840u, 2160u, false));
  assert(!kido_vk_kms_can_exact_copy(1920u, 1080u, 3840u, 2160u, true));
  assert(!kido_vk_kms_can_exact_copy(0u, 2160u, 0u, 2160u, true));
  printf("[PASS] test_kms_exact_copy_predicate\n");
}

int main(void) {
  test_kms_spec_parsing();
  test_kms_mode_selection();
  test_kms_exact_copy_predicate();
  test_kms_triple_buffer_ring();
  test_kms_slot_backing_ref_lifecycle();
  test_kms_in_formats_parsing();
  test_kms_modifier_intersection();
  uint8_t dummy[128] = {0};
  kido_vk_kms_clean_cpu_scanout(dummy, sizeof(dummy));
  printf("vk_kms_test: ALL PASSED\n");
  return 0;
}
