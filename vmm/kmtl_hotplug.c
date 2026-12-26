/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kmtl_hotplug.h"

#include <ctype.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void set_profile_err(char *err_buf, size_t err_cap, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void set_profile_err(char *err_buf, size_t err_cap, const char *fmt, ...) {
  if (!err_buf || err_cap == 0) return;
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(err_buf, err_cap, fmt, ap);
  va_end(ap);
}

static bool ascii_ieq_trimmed(const char *raw, const char *lit) {
  if (!raw || !lit) return false;
  while (*raw && isspace((unsigned char)*raw)) raw++;
  size_t len = strlen(raw);
  while (len > 0 && isspace((unsigned char)raw[len - 1])) len--;
  size_t lit_len = strlen(lit);
  if (len != lit_len) return false;
  for (size_t i = 0; i < len; i++) {
    if (tolower((unsigned char)raw[i]) != tolower((unsigned char)lit[i])) return false;
  }
  return true;
}

static bool is_empty_trimmed(const char *raw) {
  if (!raw) return true;
  while (*raw && isspace((unsigned char)*raw)) raw++;
  return *raw == '\0';
}

bool kmtl_is_graphics_opcode(uint32_t opcode) {
  return opcode >= KMTL_OP_CREATE_TEXTURE && opcode <= KMTL_OP_DESTROY_RENDER_PIPELINE;
}

bool kmtl_is_graphics_cmd_op(uint16_t op) {
  if (op == KMTL_CMD_SET_COMPUTE_TEXTURE || op == KMTL_CMD_SET_COMPUTE_SAMPLER) return true;
  if (op >= KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE && op <= KMTL_CMD_BLIT_GENERATE_MIPMAPS) return true;
  if (op >= KMTL_CMD_BEGIN_RENDER_PASS && op <= KMTL_CMD_SET_VISIBILITY_RESULT_MODE) return true;
  if (op >= KMTL_CMD_SET_VERTEX_BUFFER && op <= KMTL_CMD_SET_FRAGMENT_SAMPLER) return true;
  if (op >= KMTL_CMD_DRAW_PRIMITIVES && op <= KMTL_CMD_DRAW_INDEXED_PRIMITIVES_INDIRECT) return true;
  return false;
}

bool kmtl_profile_parse_mode(const char *s, uint32_t *out_mode) {
  if (!out_mode) return false;
  if (is_empty_trimmed(s) || ascii_ieq_trimmed(s, "auto")) {
    *out_mode = KMTL_GPU_MODE_AUTO;
    return true;
  }
  if (ascii_ieq_trimmed(s, "compute")) {
    *out_mode = KMTL_GPU_MODE_COMPUTE;
    return true;
  }
  if (ascii_ieq_trimmed(s, "graphics")) {
    *out_mode = KMTL_GPU_MODE_GRAPHICS;
    return true;
  }
  return false;
}

bool kmtl_profile_parse_metal(const char *s, uint32_t *out_metal) {
  if (!out_metal) return false;
  if (is_empty_trimmed(s)) {
    *out_metal = 0;
    return true;
  }
  if (ascii_ieq_trimmed(s, "2") || ascii_ieq_trimmed(s, "metal2")) {
    *out_metal = 2;
    return true;
  }
  if (ascii_ieq_trimmed(s, "3") || ascii_ieq_trimmed(s, "metal3")) {
    *out_metal = 3;
    return true;
  }
  if (ascii_ieq_trimmed(s, "4") || ascii_ieq_trimmed(s, "metal4")) {
    *out_metal = 4;
    return true;
  }
  return false;
}

static const struct {
  uint32_t id;
  const char *name;
  uint64_t bit;
} kmtl_family_entries[] = {
  {KMTL_GPU_FAMILY_APPLE1, "apple1", KMTL_FAM_APPLE1},
  {KMTL_GPU_FAMILY_APPLE2, "apple2", KMTL_FAM_APPLE2},
  {KMTL_GPU_FAMILY_APPLE3, "apple3", KMTL_FAM_APPLE3},
  {KMTL_GPU_FAMILY_APPLE4, "apple4", KMTL_FAM_APPLE4},
  {KMTL_GPU_FAMILY_APPLE5, "apple5", KMTL_FAM_APPLE5},
  {KMTL_GPU_FAMILY_APPLE6, "apple6", KMTL_FAM_APPLE6},
  {KMTL_GPU_FAMILY_APPLE7, "apple7", KMTL_FAM_APPLE7},
  {KMTL_GPU_FAMILY_APPLE8, "apple8", KMTL_FAM_APPLE8},
  {KMTL_GPU_FAMILY_APPLE9, "apple9", KMTL_FAM_APPLE9},
  {KMTL_GPU_FAMILY_APPLE10, "apple10", KMTL_FAM_APPLE10},
  {KMTL_GPU_FAMILY_COMMON1, "common1", KMTL_FAM_COMMON1},
  {KMTL_GPU_FAMILY_COMMON2, "common2", KMTL_FAM_COMMON2},
  {KMTL_GPU_FAMILY_COMMON3, "common3", KMTL_FAM_COMMON3},
  {KMTL_GPU_FAMILY_MAC2, "mac2", KMTL_FAM_MAC2},
};

bool kmtl_profile_parse_family(const char *s, uint32_t *out_family) {
  if (!out_family) return false;
  if (is_empty_trimmed(s)) {
    *out_family = KMTL_GPU_FAMILY_NONE;
    return true;
  }
  for (size_t i = 0; i < sizeof(kmtl_family_entries) / sizeof(kmtl_family_entries[0]); i++) {
    if (ascii_ieq_trimmed(s, kmtl_family_entries[i].name)) {
      *out_family = kmtl_family_entries[i].id;
      return true;
    }
  }
  return false;
}

const char *kmtl_profile_mode_name(uint32_t mode) {
  switch (mode) {
  case KMTL_GPU_MODE_AUTO: return "auto";
  case KMTL_GPU_MODE_COMPUTE: return "compute";
  case KMTL_GPU_MODE_GRAPHICS: return "graphics";
  default: return "unknown";
  }
}

const char *kmtl_profile_metal_name(uint32_t metal) {
  switch (metal) {
  case 2: return "metal2";
  case 3: return "metal3";
  case 4: return "metal4";
  default: return "";
  }
}

const char *kmtl_profile_family_name(uint32_t family) {
  for (size_t i = 0; i < sizeof(kmtl_family_entries) / sizeof(kmtl_family_entries[0]); i++) {
    if (kmtl_family_entries[i].id == family) return kmtl_family_entries[i].name;
  }
  return "";
}

uint64_t kmtl_profile_family_bit(uint32_t family) {
  for (size_t i = 0; i < sizeof(kmtl_family_entries) / sizeof(kmtl_family_entries[0]); i++) {
    if (kmtl_family_entries[i].id == family) return kmtl_family_entries[i].bit;
  }
  return 0;
}

static bool family_is_apple(uint32_t f) {
  return f >= KMTL_GPU_FAMILY_APPLE1 && f <= KMTL_GPU_FAMILY_APPLE10;
}

static bool family_is_common(uint32_t f) {
  return f >= KMTL_GPU_FAMILY_COMMON1 && f <= KMTL_GPU_FAMILY_COMMON3;
}

static bool family_is_valid(uint32_t f) {
  return f <= KMTL_GPU_FAMILY_MAC2;
}

static bool metal_level_is_valid(uint32_t m) {
  return m == 0 || m == 2 || m == 3 || m == 4;
}

void kmtl_profile_apply(const kmtl_gpu_profile_t *prof,
                        uint64_t hw_features,
                        uint64_t hw_family_mask,
                        uint64_t *out_features,
                        uint64_t *out_family_mask) {
  uint64_t eff_feat = hw_features;
  uint64_t eff_fam = hw_family_mask;
  const uint64_t all_apple = KMTL_FAM_APPLE1 | KMTL_FAM_APPLE2 | KMTL_FAM_APPLE3 | KMTL_FAM_APPLE4 |
                             KMTL_FAM_APPLE5 | KMTL_FAM_APPLE6 | KMTL_FAM_APPLE7 | KMTL_FAM_APPLE8 |
                             KMTL_FAM_APPLE9 | KMTL_FAM_APPLE10;

  if (prof) {
    if (prof->mode == KMTL_GPU_MODE_COMPUTE) {
      eff_feat &= ~(uint64_t)(KMTL_FEAT_GRAPHICS | KMTL_FEAT_DISPLAY | KMTL_FEAT_IOSURFACE | KMTL_FEAT_INPUT);
    }

    if (prof->max_metal == 2) {
      eff_fam &= ~(KMTL_FAM_METAL3 | KMTL_FAM_METAL4);
    } else if (prof->max_metal == 3) {
      eff_fam &= ~KMTL_FAM_METAL4;
    }

    if (family_is_apple(prof->max_family)) {
      uint32_t n = prof->max_family; /* 1..10 */
      for (uint32_t k = n + 1; k <= 10; k++) {
        eff_fam &= ~(1ULL << (k - 1));
      }
      if (n < 7) {
        eff_feat &= ~((uint64_t)KMTL_FEAT_SIMDGROUP_MATRIX | (uint64_t)KMTL_FEAT_BFLOAT16);
        eff_fam &= ~(KMTL_FAM_METAL3 | KMTL_FAM_METAL4);
      } else if (n < 9) {
        eff_feat &= ~(uint64_t)KMTL_FEAT_BFLOAT16;
        eff_fam &= ~KMTL_FAM_METAL4;
      }
    } else if (family_is_common(prof->max_family)) {
      uint32_t n = prof->max_family - KMTL_GPU_FAMILY_COMMON1 + 1; /* 1..3 */
      eff_fam &= ~(all_apple | KMTL_FAM_MAC2 | KMTL_FAM_METAL4);
      for (uint32_t k = n + 1; k <= 3; k++) {
        eff_fam &= ~(1ULL << (16 + (k - 1)));
      }
      if (n < 3) {
        eff_feat &= ~((uint64_t)KMTL_FEAT_SIMDGROUP_MATRIX | (uint64_t)KMTL_FEAT_BFLOAT16);
        eff_fam &= ~KMTL_FAM_METAL3;
      }
    } else if (prof->max_family == KMTL_GPU_FAMILY_MAC2) {
      eff_fam &= ~(all_apple | KMTL_FAM_METAL4);
    }
  }

  if (out_features) *out_features = eff_feat;
  if (out_family_mask) *out_family_mask = eff_fam;
}

bool kmtl_profile_validate_config(const kmtl_gpu_profile_t *prof, char *err_buf, size_t err_cap) {
  if (!prof) return true;
  if (prof->mode > KMTL_GPU_MODE_GRAPHICS) {
    set_profile_err(err_buf, err_cap, "invalid GPU mode %u", prof->mode);
    return false;
  }
  if (!metal_level_is_valid(prof->min_metal)) {
    set_profile_err(err_buf, err_cap, "invalid min_metal %u (expected 2, 3, or 4)", prof->min_metal);
    return false;
  }
  if (!metal_level_is_valid(prof->max_metal)) {
    set_profile_err(err_buf, err_cap, "invalid max_metal %u (expected 2, 3, or 4)", prof->max_metal);
    return false;
  }
  if (prof->min_metal != 0 && prof->max_metal != 0 && prof->min_metal > prof->max_metal) {
    set_profile_err(err_buf, err_cap, "min_metal %s exceeds max_metal %s",
                    kmtl_profile_metal_name(prof->min_metal), kmtl_profile_metal_name(prof->max_metal));
    return false;
  }
  if (!family_is_valid(prof->min_family)) {
    set_profile_err(err_buf, err_cap, "invalid min_family %u", prof->min_family);
    return false;
  }
  if (!family_is_valid(prof->max_family)) {
    set_profile_err(err_buf, err_cap, "invalid max_family %u", prof->max_family);
    return false;
  }

  const uint64_t all_fam = KMTL_FAM_APPLE1 | KMTL_FAM_APPLE2 | KMTL_FAM_APPLE3 | KMTL_FAM_APPLE4 |
                           KMTL_FAM_APPLE5 | KMTL_FAM_APPLE6 | KMTL_FAM_APPLE7 | KMTL_FAM_APPLE8 |
                           KMTL_FAM_APPLE9 | KMTL_FAM_APPLE10 | KMTL_FAM_COMMON1 | KMTL_FAM_COMMON2 |
                           KMTL_FAM_COMMON3 | KMTL_FAM_MAC2 | KMTL_FAM_METAL3 | KMTL_FAM_METAL4;
  const uint64_t all_feat = (uint64_t)KMTL_FEAT_GRAPHICS | (uint64_t)KMTL_FEAT_BFLOAT16 |
                            (uint64_t)KMTL_FEAT_SIMDGROUP_MATRIX;

  if (prof->min_family != KMTL_GPU_FAMILY_NONE && prof->max_family != KMTL_GPU_FAMILY_NONE) {
    if ((family_is_apple(prof->min_family) && family_is_apple(prof->max_family) &&
         prof->min_family > prof->max_family) ||
        (family_is_common(prof->min_family) && family_is_common(prof->max_family) &&
         prof->min_family > prof->max_family)) {
      set_profile_err(err_buf, err_cap, "min_family %s exceeds max_family %s",
                      kmtl_profile_family_name(prof->min_family), kmtl_profile_family_name(prof->max_family));
      return false;
    }
    uint64_t capped_fam = 0;
    kmtl_profile_apply(prof, all_feat, all_fam, NULL, &capped_fam);
    if ((capped_fam & kmtl_profile_family_bit(prof->min_family)) == 0) {
      set_profile_err(err_buf, err_cap, "min_family %s is incompatible with max_family %s",
                      kmtl_profile_family_name(prof->min_family), kmtl_profile_family_name(prof->max_family));
      return false;
    }
  }

  if (prof->min_metal != 0 && prof->max_family != KMTL_GPU_FAMILY_NONE) {
    uint64_t capped_fam = 0;
    kmtl_profile_apply(prof, all_feat, all_fam, NULL, &capped_fam);
    if (prof->min_metal == 3 && (capped_fam & KMTL_FAM_METAL3) == 0) {
      set_profile_err(err_buf, err_cap, "min_metal metal3 is incompatible with max_family %s",
                      kmtl_profile_family_name(prof->max_family));
      return false;
    }
    if (prof->min_metal == 4 && (capped_fam & KMTL_FAM_METAL4) == 0) {
      set_profile_err(err_buf, err_cap, "min_metal metal4 is incompatible with max_family %s",
                      kmtl_profile_family_name(prof->max_family));
      return false;
    }
  }

  return true;
}

bool kmtl_profile_validate(const kmtl_gpu_profile_t *prof,
                           uint64_t hw_features,
                           uint64_t hw_family_mask,
                           char *err_buf,
                           size_t err_cap) {
  if (!kmtl_profile_validate_config(prof, err_buf, err_cap)) return false;
  if (!prof) return true;

  if (prof->mode == KMTL_GPU_MODE_GRAPHICS && (hw_features & KMTL_FEAT_GRAPHICS) == 0) {
    set_profile_err(err_buf, err_cap,
                    "GPU does not support required mode 'graphics' (KMTL_FEAT_GRAPHICS unavailable)");
    return false;
  }
  if (prof->min_metal == 3 && (hw_family_mask & KMTL_FAM_METAL3) == 0) {
    set_profile_err(err_buf, err_cap, "GPU does not support required Metal API level 'metal3'");
    return false;
  }
  if (prof->min_metal == 4 && (hw_family_mask & KMTL_FAM_METAL4) == 0) {
    set_profile_err(err_buf, err_cap, "GPU does not support required Metal API level 'metal4'");
    return false;
  }
  if (prof->min_family != KMTL_GPU_FAMILY_NONE) {
    uint64_t bit = kmtl_profile_family_bit(prof->min_family);
    if ((hw_family_mask & bit) == 0) {
      set_profile_err(err_buf, err_cap, "GPU does not support required family '%s'",
                      kmtl_profile_family_name(prof->min_family));
      return false;
    }
  }
  return true;
}

const char *kmtl_profile_format_mode(uint64_t effective_features) {
  return (effective_features & KMTL_FEAT_GRAPHICS) ? "graphics" : "compute";
}

const char *kmtl_profile_format_api(uint64_t effective_family_mask) {
  if (effective_family_mask & KMTL_FAM_METAL4) return "metal4";
  if (effective_family_mask & KMTL_FAM_METAL3) return "metal3";
  return "metal2";
}

const char *kmtl_profile_format_family(uint64_t effective_family_mask) {
  for (uint32_t k = 10; k >= 1; k--) {
    if (effective_family_mask & (1ULL << (k - 1))) {
      return kmtl_profile_family_name(k);
    }
  }
  if (effective_family_mask & KMTL_FAM_MAC2) return "mac2";
  if (effective_family_mask & KMTL_FAM_COMMON3) return "common3";
  if (effective_family_mask & KMTL_FAM_COMMON2) return "common2";
  if (effective_family_mask & KMTL_FAM_COMMON1) return "common1";
  return "unknown";
}

static bool rate_limiter_take(kmtl_rate_limiter_t *rl, uint64_t now_ns) {
  if (!(rl->rate_per_sec > 0.0) || !isfinite(rl->rate_per_sec)) return true;
  if (!rl->initialized) {
    rl->tokens = rl->burst;
    rl->last_ns = now_ns;
    rl->initialized = true;
  } else if (now_ns > rl->last_ns) {
    double dt_sec = (double)(now_ns - rl->last_ns) * 1e-9;
    rl->tokens += dt_sec * rl->rate_per_sec;
    if (rl->tokens > rl->burst) rl->tokens = rl->burst;
    rl->last_ns = now_ns;
  }
  if (rl->tokens < 1.0) return false;
  rl->tokens -= 1.0;
  return true;
}

bool kmtl_hotplug_init(kmtl_hotplug_mgr_t *mgr, uint32_t max_slots) {
  if (!mgr) return false;
  memset(mgr, 0, sizeof(*mgr));
  mgr->max_slots = max_slots; /* 0 = unlimited OSS default */
  mgr->next_generation = 1u;
  mgr->limiter.rate_per_sec = KMTL_HOTPLUG_DEFAULT_RATE_PER_SEC;
  mgr->limiter.burst = KMTL_HOTPLUG_DEFAULT_BURST;
  mgr->limiter.tokens = KMTL_HOTPLUG_DEFAULT_BURST;
  return true;
}

void kmtl_hotplug_destroy(kmtl_hotplug_mgr_t *mgr) {
  if (!mgr) return;
  free(mgr->slots);
  memset(mgr, 0, sizeof(*mgr));
}

void kmtl_hotplug_set_max_slots(kmtl_hotplug_mgr_t *mgr, uint32_t max_slots) {
  if (!mgr) return;
  mgr->max_slots = max_slots;
}

void kmtl_hotplug_set_rate_limit(kmtl_hotplug_mgr_t *mgr, double rate_per_sec, double burst) {
  if (!mgr) return;
  if (!(rate_per_sec > 0.0) || !isfinite(rate_per_sec)) {
    mgr->limiter.rate_per_sec = 0.0;
    mgr->limiter.burst = 0.0;
    mgr->limiter.tokens = 0.0;
    mgr->limiter.initialized = false;
    return;
  }
  if (!(burst >= 1.0) || !isfinite(burst)) burst = 1.0;
  mgr->limiter.rate_per_sec = rate_per_sec;
  mgr->limiter.burst = burst;
  mgr->limiter.tokens = burst;
  mgr->limiter.initialized = false;
}

uint32_t kmtl_hotplug_active_count(const kmtl_hotplug_mgr_t *mgr) {
  if (!mgr) return 0;
  uint32_t n = 0;
  for (size_t i = 0; i < mgr->count; i++) {
    if (mgr->slots[i].in_use &&
        (mgr->slots[i].state == KMTL_SLOT_STATE_ONLINE ||
         mgr->slots[i].state == KMTL_SLOT_STATE_REMOVAL_REQUESTED)) {
      n++;
    }
  }
  return n;
}

bool kmtl_hotplug_is_dormant(const kmtl_hotplug_mgr_t *mgr) {
  return kmtl_hotplug_active_count(mgr) == 0;
}

kmtl_hotplug_slot_t *kmtl_hotplug_find_slot(kmtl_hotplug_mgr_t *mgr, uint32_t slot_id) {
  if (!mgr) return NULL;
  for (size_t i = 0; i < mgr->count; i++) {
    if (mgr->slots[i].in_use && mgr->slots[i].slot_id == slot_id) {
      return &mgr->slots[i];
    }
  }
  return NULL;
}

const kmtl_hotplug_slot_t *kmtl_hotplug_find_slot_const(const kmtl_hotplug_mgr_t *mgr, uint32_t slot_id) {
  if (!mgr) return NULL;
  for (size_t i = 0; i < mgr->count; i++) {
    if (mgr->slots[i].in_use && mgr->slots[i].slot_id == slot_id) {
      return &mgr->slots[i];
    }
  }
  return NULL;
}

static bool pick_next_free_slot_id(const kmtl_hotplug_mgr_t *mgr, uint32_t *out_id) {
  for (uint32_t cand = 0; cand < UINT32_MAX; cand++) {
    if (!kmtl_hotplug_find_slot_const(mgr, cand)) {
      *out_id = cand;
      return true;
    }
  }
  return false;
}

int32_t kmtl_hotplug_attach(kmtl_hotplug_mgr_t *mgr,
                            uint64_t now_ns,
                            bool has_explicit_slot,
                            uint32_t explicit_slot_id,
                            uint64_t lease_min_ns,
                            uint64_t bar4_offset,
                            uint64_t bar4_size,
                            uint64_t private_vram_bytes,
                            uint32_t slot_flags,
                            const char *spec,
                            const struct kmtl_device_info *info,
                            uint32_t *out_slot_id,
                            uint32_t *out_generation) {
  if (!mgr || !info) return KMTL_ERR_INVAL;

  /* Enforce hard protocol minimum lease floor of 5 ms. */
  if (lease_min_ns == 0) {
    lease_min_ns = KMTL_MIN_LEASE_NS;
  } else if (lease_min_ns < KMTL_MIN_LEASE_NS) {
    return KMTL_ERR_INVAL;
  }

  if (mgr->max_slots > 0 && kmtl_hotplug_active_count(mgr) >= mgr->max_slots) {
    return KMTL_ERR_NOSPC;
  }

  uint32_t slot_id = explicit_slot_id;
  if (has_explicit_slot) {
    if (kmtl_hotplug_find_slot_const(mgr, slot_id) != NULL) {
      return KMTL_ERR_BUSY;
    }
  } else {
    if (!pick_next_free_slot_id(mgr, &slot_id)) {
      return KMTL_ERR_NOSPC;
    }
  }

  if (!rate_limiter_take(&mgr->limiter, now_ns)) {
    return KMTL_ERR_BUSY;
  }

  kmtl_hotplug_slot_t *target = NULL;
  for (size_t i = 0; i < mgr->count; i++) {
    if (!mgr->slots[i].in_use) {
      target = &mgr->slots[i];
      break;
    }
  }
  if (!target) {
    if (mgr->count == mgr->cap) {
      if (mgr->cap > SIZE_MAX / (2 * sizeof(*mgr->slots))) return KMTL_ERR_NOMEM;
      size_t new_cap = mgr->cap ? mgr->cap * 2 : 16;
      kmtl_hotplug_slot_t *grown = realloc(mgr->slots, new_cap * sizeof(*grown));
      if (!grown) return KMTL_ERR_NOMEM;
      mgr->slots = grown;
      mgr->cap = new_cap;
    }
    target = &mgr->slots[mgr->count++];
  }

  memset(target, 0, sizeof(*target));
  uint32_t gen = mgr->next_generation++;
  if (mgr->next_generation == 0) mgr->next_generation = 1u;

  target->in_use = true;
  target->slot_id = slot_id;
  target->generation = gen;
  target->state = KMTL_SLOT_STATE_ONLINE;
  target->flags = slot_flags | KMTL_SLOT_FLAG_REMOVABLE;
  target->bar4_offset = bar4_offset;
  target->bar4_size = bar4_size;
  target->private_vram_bytes = private_vram_bytes;
  target->lease_min_ns = lease_min_ns;
  target->attached_at_ns = now_ns;
  if (spec && spec[0] != '\0') {
    size_t slen = strlen(spec);
    if (slen >= sizeof(target->spec)) slen = sizeof(target->spec) - 1;
    memcpy(target->spec, spec, slen);
    target->spec[slen] = '\0';
  }
  target->info = *info;
  target->effective_features = (uint64_t)info->flags;
  target->effective_family_mask = info->gpu_family_mask;

  mgr->topology_epoch++;
  if (out_slot_id) *out_slot_id = slot_id;
  if (out_generation) *out_generation = gen;
  return KMTL_OK;
}

int32_t kmtl_hotplug_begin_detach(kmtl_hotplug_mgr_t *mgr,
                                  uint32_t slot_id,
                                  uint64_t now_ns,
                                  bool bypass_rate_limit) {
  if (!mgr) return KMTL_ERR_INVAL;
  kmtl_hotplug_slot_t *slot = kmtl_hotplug_find_slot(mgr, slot_id);
  if (!slot || slot->state == KMTL_SLOT_STATE_OFFLINE || slot->state == KMTL_SLOT_STATE_REMOVED) {
    return KMTL_ERR_NOENT;
  }

  /* Enforce hard minimum attach lease floor. */
  uint64_t elapsed = (now_ns >= slot->attached_at_ns) ? (now_ns - slot->attached_at_ns) : 0;
  uint64_t floor_ns = slot->lease_min_ns >= KMTL_MIN_LEASE_NS ? slot->lease_min_ns : KMTL_MIN_LEASE_NS;
  if (elapsed < floor_ns) {
    return KMTL_ERR_BUSY;
  }

  if (!bypass_rate_limit && !rate_limiter_take(&mgr->limiter, now_ns)) {
    return KMTL_ERR_BUSY;
  }

  if (slot->state == KMTL_SLOT_STATE_ONLINE) {
    slot->state = KMTL_SLOT_STATE_REMOVAL_REQUESTED;
    mgr->topology_epoch++;
  }
  return KMTL_OK;
}

int32_t kmtl_hotplug_finish_detach(kmtl_hotplug_mgr_t *mgr,
                                   uint32_t slot_id,
                                   uint64_t zeroized_bytes) {
  if (!mgr) return KMTL_ERR_INVAL;
  kmtl_hotplug_slot_t *slot = kmtl_hotplug_find_slot(mgr, slot_id);
  if (!slot) return KMTL_ERR_NOENT;

  slot->state = KMTL_SLOT_STATE_REMOVED;
  slot->zeroized_bytes += zeroized_bytes;
  slot->zeroize_passes++;
  mgr->total_zeroize_passes++;
  mgr->total_zeroized_bytes += zeroized_bytes;
  slot->in_use = false;
  mgr->topology_epoch++;
  return KMTL_OK;
}

static int cmp_slot_ptrs(const void *a, const void *b) {
  const kmtl_hotplug_slot_t *sa = *(const kmtl_hotplug_slot_t *const *)a;
  const kmtl_hotplug_slot_t *sb = *(const kmtl_hotplug_slot_t *const *)b;
  if (sa->slot_id < sb->slot_id) return -1;
  if (sa->slot_id > sb->slot_id) return 1;
  return 0;
}

size_t kmtl_hotplug_encode_list(const kmtl_hotplug_mgr_t *mgr,
                                uint64_t start_index,
                                void *out_buf,
                                size_t out_cap) {
  if (!mgr || !out_buf || out_cap < sizeof(struct kmtl_list_devices_hdr)) return 0;

  const kmtl_hotplug_slot_t **active = NULL;
  uint32_t total = 0;
  if (mgr->count > 0) {
    active = calloc(mgr->count, sizeof(*active));
    if (!active) return 0;
    for (size_t i = 0; i < mgr->count; i++) {
      if (mgr->slots[i].in_use &&
          (mgr->slots[i].state == KMTL_SLOT_STATE_ONLINE ||
           mgr->slots[i].state == KMTL_SLOT_STATE_REMOVAL_REQUESTED)) {
        active[total++] = &mgr->slots[i];
      }
    }
    if (total > 1) {
      qsort(active, total, sizeof(*active), cmp_slot_ptrs);
    }
  }

  uint32_t max_entries = (uint32_t)((out_cap - sizeof(struct kmtl_list_devices_hdr)) /
                                    sizeof(struct kmtl_device_slot_info));
  uint32_t start = (start_index >= total) ? total : (uint32_t)start_index;
  uint32_t avail = total - start;
  uint32_t count = avail < max_entries ? avail : max_entries;

  struct kmtl_list_devices_hdr hdr;
  memset(&hdr, 0, sizeof(hdr));
  hdr.topology_epoch = mgr->topology_epoch;
  hdr.count = count;
  hdr.total_count = total;

  uint8_t *dst = (uint8_t *)out_buf;
  memcpy(dst, &hdr, sizeof(hdr));
  size_t written = sizeof(hdr);

  for (uint32_t i = 0; i < count; i++) {
    const kmtl_hotplug_slot_t *s = active[start + i];
    struct kmtl_device_slot_info ent;
    memset(&ent, 0, sizeof(ent));
    ent.slot_id = s->slot_id;
    ent.generation = s->generation;
    ent.state = s->state;
    ent.flags = s->flags;
    ent.bar4_offset = s->bar4_offset;
    ent.bar4_size = s->bar4_size;
    ent.private_vram_bytes = s->private_vram_bytes;
    ent.lease_min_ns = s->lease_min_ns;
    ent.info = s->info;
    memcpy(dst + written, &ent, sizeof(ent));
    written += sizeof(ent);
  }

  free(active);
  return written;
}
