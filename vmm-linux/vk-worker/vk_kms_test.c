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

int main(void) {
  test_kms_spec_parsing();
  test_kms_mode_selection();
  test_kms_triple_buffer_ring();
  uint8_t dummy[128] = {0};
  kido_vk_kms_clean_cpu_scanout(dummy, sizeof(dummy));
  printf("vk_kms_test: ALL PASSED\n");
  return 0;
}
