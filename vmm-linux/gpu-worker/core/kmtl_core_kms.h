/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure Vulkan/DRM-free KMS helper core: spec parsing, mode selection,
 * IN_FORMATS blob decoding, modifier intersection, triple-buffer flip ring,
 * slot backing reference lifecycle, and ARM64 CPU scanout cache maintenance.
 */
#ifndef KIDO_KMTL_CORE_KMS_H
#define KIDO_KMTL_CORE_KMS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIDO_KMS_SLOTS 3u
#define KIDO_KMS_CARD_MAX 64u
#define KIDO_KMS_CONN_MAX 32u
#define KIDO_KMS_MAX_MODIFIERS 64u
#define KIDO_KMS_FORMAT_XRGB8888 0x34325258u
#define KIDO_KMS_FORMAT_ARGB8888 0x34325241u
#define KIDO_KMS_MOD_LINEAR 0ULL
#define KIDO_KMS_MOD_INVALID 0x00ffffffffffffffULL
#define KIDO_KMS_MODE_TYPE_PREFERRED (1u << 3)

typedef struct {
  uint64_t modifier;
  bool exportable;
  bool importable;
  bool blit_dst;
} kido_vk_kms_vk_mod_t;

typedef struct {
  uint64_t modifiers[KIDO_KMS_MAX_MODIFIERS];
  size_t count;
  bool prefer_linear;
  bool use_dumb_import;
  bool all_blit_dst;
} kido_vk_kms_mod_choice_t;

typedef struct {
  bool auto_card;
  char card_path[KIDO_KMS_CARD_MAX];
  char connector[KIDO_KMS_CONN_MAX];
  uint32_t width;
  uint32_t height;
  uint32_t refresh_hz;
} kido_vk_kms_spec_t;

typedef struct {
  uint32_t width;
  uint32_t height;
  uint32_t refresh_hz;
  uint32_t type;
} kido_vk_kms_mode_t;

typedef enum {
  KIDO_KMS_SLOT_FREE = 0,
  KIDO_KMS_SLOT_PENDING = 1,
  KIDO_KMS_SLOT_ON_SCREEN = 2,
} kido_vk_kms_slot_state_t;

typedef struct {
  kido_vk_kms_slot_state_t state[KIDO_KMS_SLOTS];
  bool has_pending;
  uint32_t pending_slot;
  bool has_on_screen;
  uint32_t on_screen_slot;
  uint32_t next_cursor;
  uint64_t flips_submitted;
  uint64_t flips_completed;
} kido_vk_kms_ring_t;

typedef void (*kido_vk_kms_release_cb)(void *backing, void *ctx);

typedef struct {
  void *slot_backing[KIDO_KMS_SLOTS];
  kido_vk_kms_release_cb release_cb;
  void *release_ctx;
} kido_vk_kms_slot_refs_t;

bool kido_vk_kms_parse_spec(const char *raw, kido_vk_kms_spec_t *out);
int kido_vk_kms_select_mode(const kido_vk_kms_mode_t *modes,
                            size_t count,
                            const kido_vk_kms_spec_t *spec);
bool kido_vk_kms_parse_in_formats(const void *blob,
                                  size_t blob_len,
                                  uint32_t fourcc,
                                  uint64_t *out_mods,
                                  size_t max_mods,
                                  size_t *out_count);
bool kido_vk_kms_intersect_modifiers(const uint64_t *drm_mods,
                                     size_t drm_count,
                                     const kido_vk_kms_vk_mod_t *vk_mods,
                                     size_t vk_count,
                                     bool can_export,
                                     bool can_import_dumb,
                                     kido_vk_kms_mod_choice_t *out);

bool kido_vk_kms_can_exact_copy(uint32_t src_w,
                                uint32_t src_h,
                                uint32_t dst_w,
                                uint32_t dst_h,
                                bool src_is_bgra8);

void kido_vk_kms_ring_init(kido_vk_kms_ring_t *r);
int kido_vk_kms_ring_acquire(kido_vk_kms_ring_t *r);
bool kido_vk_kms_ring_mark_pending(kido_vk_kms_ring_t *r, uint32_t slot, bool sync_modeset);
bool kido_vk_kms_ring_complete_flip(kido_vk_kms_ring_t *r, uint32_t slot);
void kido_vk_kms_ring_abort_pending(kido_vk_kms_ring_t *r, uint32_t slot);

void kido_vk_kms_slot_refs_init(kido_vk_kms_slot_refs_t *sr,
                                kido_vk_kms_release_cb release_cb,
                                void *release_ctx);
void kido_vk_kms_slot_refs_bind(kido_vk_kms_slot_refs_t *sr, uint32_t slot, void *backing);
void kido_vk_kms_slot_refs_release(kido_vk_kms_slot_refs_t *sr, uint32_t slot);
void kido_vk_kms_slot_refs_release_all(kido_vk_kms_slot_refs_t *sr);

void kido_vk_kms_clean_cpu_scanout(const void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* KIDO_KMTL_CORE_KMS_H */
