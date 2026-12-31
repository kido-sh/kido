/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kmtl_core_kms.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

#define KIDO_DRM_FMT_BLOB_VER 1u
#define KIDO_DRM_FMT_BLOB_HDR_SZ 24u
#define KIDO_DRM_FMT_MOD_ENTRY_SZ 24u

static bool parse_u32_range(const char *s, size_t len, uint32_t min_v, uint32_t max_v, uint32_t *out) {
  if (!s || len == 0u || len > 10u) return false;
  uint64_t val = 0ULL;
  for (size_t i = 0u; i < len; i++) {
    if (s[i] < '0' || s[i] > '9') return false;
    val = val * 10ULL + (uint64_t)(s[i] - '0');
    if (val > (uint64_t)max_v) return false;
  }
  if (val < (uint64_t)min_v) return false;
  *out = (uint32_t)val;
  return true;
}

static bool parse_mode_token(const char *tok, uint32_t *out_w, uint32_t *out_h, uint32_t *out_hz) {
  if (!tok || tok[0] == '\0') return false;
  const char *x = strchr(tok, 'x');
  if (!x) x = strchr(tok, 'X');
  if (!x) return false;
  const char *at = strchr(x + 1, '@');
  size_t w_len = (size_t)(x - tok);
  size_t h_len = at ? (size_t)(at - (x + 1)) : strlen(x + 1);
  uint32_t w = 0u, h = 0u, hz = 0u;
  if (!parse_u32_range(tok, w_len, 64u, 16384u, &w)) return false;
  if (!parse_u32_range(x + 1, h_len, 64u, 16384u, &h)) return false;
  if (at) {
    if (!parse_u32_range(at + 1, strlen(at + 1), 1u, 1000u, &hz)) return false;
  }
  *out_w = w;
  *out_h = h;
  *out_hz = hz;
  return true;
}

static bool valid_card_name(const char *s, char out_path[KIDO_KMS_CARD_MAX]) {
  if (!s || s[0] == '\0') return false;
  const char *num = NULL;
  if (strncmp(s, "/dev/dri/card", 13) == 0) {
    num = s + 13;
  } else if (strncmp(s, "card", 4) == 0) {
    num = s + 4;
  } else {
    return false;
  }
  uint32_t card_idx = 0u;
  if (!parse_u32_range(num, strlen(num), 0u, 63u, &card_idx)) return false;
  int n = snprintf(out_path, KIDO_KMS_CARD_MAX, "/dev/dri/card%u", card_idx);
  return n > 0 && (size_t)n < KIDO_KMS_CARD_MAX;
}

static bool valid_connector_name(const char *s) {
  if (!s || s[0] == '\0' || strlen(s) >= KIDO_KMS_CONN_MAX) return false;
  for (const char *p = s; *p; p++) {
    unsigned char c = (unsigned char)*p;
    if (!(isalnum(c) || c == '-' || c == '_')) return false;
  }
  return true;
}

bool kido_vk_kms_parse_spec(const char *raw, kido_vk_kms_spec_t *out) {
  if (!raw || !out || raw[0] == '\0') return false;
  memset(out, 0, sizeof(*out));

  char buf[160];
  size_t rlen = strlen(raw);
  if (rlen >= sizeof(buf)) return false;
  memcpy(buf, raw, rlen + 1u);

  char *parts[3] = {NULL, NULL, NULL};
  size_t nparts = 0u;
  char *cur = buf;
  for (;;) {
    if (nparts >= 3u) return false;
    parts[nparts++] = cur;
    char *colon = strchr(cur, ':');
    if (!colon) break;
    *colon = '\0';
    cur = colon + 1;
  }

  if (strcmp(parts[0], "auto") == 0) {
    out->auto_card = true;
    if (nparts == 1u) return true;
    if (nparts == 2u) {
      if (parse_mode_token(parts[1], &out->width, &out->height, &out->refresh_hz)) return true;
      if (valid_connector_name(parts[1])) {
        snprintf(out->connector, sizeof(out->connector), "%s", parts[1]);
        return true;
      }
      return false;
    }
    if (!valid_connector_name(parts[1])) return false;
    snprintf(out->connector, sizeof(out->connector), "%s", parts[1]);
    return parse_mode_token(parts[2], &out->width, &out->height, &out->refresh_hz);
  }

  if (!valid_card_name(parts[0], out->card_path)) return false;
  if (nparts == 1u) return true;
  if (nparts == 2u) {
    if (parse_mode_token(parts[1], &out->width, &out->height, &out->refresh_hz)) return true;
    if (valid_connector_name(parts[1])) {
      snprintf(out->connector, sizeof(out->connector), "%s", parts[1]);
      return true;
    }
    return false;
  }
  if (!valid_connector_name(parts[1])) return false;
  snprintf(out->connector, sizeof(out->connector), "%s", parts[1]);
  return parse_mode_token(parts[2], &out->width, &out->height, &out->refresh_hz);
}

int kido_vk_kms_select_mode(const kido_vk_kms_mode_t *modes,
                            size_t count,
                            const kido_vk_kms_spec_t *spec) {
  if (!modes || count == 0u || !spec) return -1;

  int best_idx = -1;
  int64_t best_score = INT64_MIN;

  for (size_t i = 0u; i < count; i++) {
    const kido_vk_kms_mode_t *m = &modes[i];
    if (m->width == 0u || m->height == 0u) continue;
    int64_t score = 0;

    if (spec->width > 0u && spec->height > 0u) {
      bool exact_dim = (m->width == spec->width && m->height == spec->height);
      if (exact_dim) {
        score += 1000000000LL;
      } else {
        int64_t dw = (int64_t)m->width - (int64_t)spec->width;
        int64_t dh = (int64_t)m->height - (int64_t)spec->height;
        if (dw < 0) dw = -dw;
        if (dh < 0) dh = -dh;
        score -= (dw + dh) * 1000LL;
      }
      if (spec->refresh_hz > 0u) {
        int64_t dr = (int64_t)m->refresh_hz - (int64_t)spec->refresh_hz;
        if (dr < 0) dr = -dr;
        if (dr <= 1) {
          score += 10000000LL;
        } else {
          score -= dr * 10000LL;
        }
      } else {
        score += (int64_t)m->refresh_hz * 100LL;
      }
      if ((m->type & KIDO_KMS_MODE_TYPE_PREFERRED) != 0u) {
        score += 10LL;
      }
    } else {
      if ((m->type & KIDO_KMS_MODE_TYPE_PREFERRED) != 0u) {
        score += 1000000000LL;
      }
      if (spec->refresh_hz > 0u) {
        int64_t dr = (int64_t)m->refresh_hz - (int64_t)spec->refresh_hz;
        if (dr < 0) dr = -dr;
        if (dr <= 1) score += 10000000LL;
        else score -= dr * 10000LL;
      } else {
        score += (int64_t)m->refresh_hz * 100LL;
      }
      score += (int64_t)m->width * (int64_t)m->height / 1000LL;
    }

    if (score > best_score) {
      best_score = score;
      best_idx = (int)i;
    }
  }
  return best_idx;
}

static uint32_t read_u32_le(const uint8_t *p) {
  uint32_t v = 0u;
  memcpy(&v, p, sizeof(v));
  return v;
}

static uint64_t read_u64_le(const uint8_t *p) {
  uint64_t v = 0ULL;
  memcpy(&v, p, sizeof(v));
  return v;
}

static bool mod_list_contains(const uint64_t *mods, size_t count, uint64_t mod) {
  for (size_t i = 0u; i < count; i++) {
    if (mods[i] == mod) return true;
  }
  return false;
}

bool kido_vk_kms_parse_in_formats(const void *blob,
                                  size_t blob_len,
                                  uint32_t fourcc,
                                  uint64_t *out_mods,
                                  size_t max_mods,
                                  size_t *out_count) {
  if (out_count) *out_count = 0u;
  if (!blob || !out_count || blob_len < KIDO_DRM_FMT_BLOB_HDR_SZ ||
      (max_mods > 0u && !out_mods)) {
    return false;
  }

  const uint8_t *base = (const uint8_t *)blob;
  uint32_t version = read_u32_le(base + 0u);
  uint32_t count_formats = read_u32_le(base + 8u);
  uint32_t formats_offset = read_u32_le(base + 12u);
  uint32_t count_modifiers = read_u32_le(base + 16u);
  uint32_t modifiers_offset = read_u32_le(base + 20u);

  if (version != KIDO_DRM_FMT_BLOB_VER) return false;

  if (count_formats > 0u) {
    if (formats_offset < KIDO_DRM_FMT_BLOB_HDR_SZ || formats_offset > blob_len) return false;
    size_t avail = blob_len - (size_t)formats_offset;
    if ((size_t)count_formats > avail / sizeof(uint32_t)) return false;
  }
  if (count_modifiers > 0u) {
    if (modifiers_offset < KIDO_DRM_FMT_BLOB_HDR_SZ || modifiers_offset > blob_len) return false;
    size_t avail = blob_len - (size_t)modifiers_offset;
    if ((size_t)count_modifiers > avail / KIDO_DRM_FMT_MOD_ENTRY_SZ) return false;
  }

  bool found_fmt = false;
  uint32_t fmt_idx = 0u;
  for (uint32_t fi = 0u; fi < count_formats; fi++) {
    uint32_t f = read_u32_le(base + formats_offset + (size_t)fi * sizeof(uint32_t));
    if (f == fourcc) {
      found_fmt = true;
      fmt_idx = fi;
      break;
    }
  }
  if (!found_fmt) return true;

  size_t n = 0u;
  for (uint32_t mi = 0u; mi < count_modifiers; mi++) {
    const uint8_t *ent = base + modifiers_offset + (size_t)mi * KIDO_DRM_FMT_MOD_ENTRY_SZ;
    uint64_t fmask = read_u64_le(ent + 0u);
    uint32_t foff = read_u32_le(ent + 8u);
    uint64_t mod = read_u64_le(ent + 16u);
    if (mod == KIDO_KMS_MOD_INVALID) continue;
    if (fmt_idx < foff || (fmt_idx - foff) >= 64u) continue;
    if ((fmask & (1ULL << (fmt_idx - foff))) == 0ULL) continue;
    if (mod_list_contains(out_mods, n, mod)) continue;
    if (n < max_mods) {
      out_mods[n++] = mod;
    }
  }

  *out_count = n;
  return true;
}

bool kido_vk_kms_intersect_modifiers(const uint64_t *drm_mods,
                                     size_t drm_count,
                                     const kido_vk_kms_vk_mod_t *vk_mods,
                                     size_t vk_count,
                                     bool can_export,
                                     bool can_import_dumb,
                                     kido_vk_kms_mod_choice_t *out) {
  if (!out) return false;
  memset(out, 0, sizeof(*out));
  if (!drm_mods || drm_count == 0u || !vk_mods || vk_count == 0u) return false;

  if (mod_list_contains(drm_mods, drm_count, KIDO_KMS_MOD_LINEAR)) {
    for (size_t vi = 0u; vi < vk_count; vi++) {
      if (vk_mods[vi].modifier != KIDO_KMS_MOD_LINEAR) continue;
      bool linear_import = vk_mods[vi].importable && can_import_dumb;
      bool linear_export = vk_mods[vi].exportable && can_export;
      if (linear_import || linear_export) {
        out->modifiers[0] = KIDO_KMS_MOD_LINEAR;
        out->count = 1u;
        out->prefer_linear = true;
        out->use_dumb_import = linear_import;
        out->all_blit_dst = vk_mods[vi].blit_dst;
        return true;
      }
    }
  }

  if (!can_export) return false;

  for (int pass = 0; pass < 2; pass++) {
    bool require_blit = (pass == 0);
    size_t n = 0u;
    for (size_t di = 0u; di < drm_count; di++) {
      uint64_t dmod = drm_mods[di];
      if (dmod == KIDO_KMS_MOD_LINEAR || dmod == KIDO_KMS_MOD_INVALID) continue;
      if (mod_list_contains(out->modifiers, n, dmod)) continue;
      for (size_t vi = 0u; vi < vk_count; vi++) {
        if (vk_mods[vi].modifier != dmod) continue;
        if (!vk_mods[vi].exportable) continue;
        if (require_blit && !vk_mods[vi].blit_dst) continue;
        if (n < KIDO_KMS_MAX_MODIFIERS) {
          out->modifiers[n++] = dmod;
        }
        break;
      }
    }
    if (n > 0u) {
      out->count = n;
      out->prefer_linear = false;
      out->use_dumb_import = false;
      out->all_blit_dst = require_blit;
      return true;
    }
  }

  return false;
}

bool kido_vk_kms_can_exact_copy(uint32_t src_w,
                                uint32_t src_h,
                                uint32_t dst_w,
                                uint32_t dst_h,
                                bool src_is_bgra8) {
  return src_is_bgra8 && src_w > 0u && src_h > 0u && src_w == dst_w && src_h == dst_h;
}

void kido_vk_kms_ring_init(kido_vk_kms_ring_t *r) {
  if (!r) return;
  memset(r, 0, sizeof(*r));
}

int kido_vk_kms_ring_acquire(kido_vk_kms_ring_t *r) {
  if (!r) return -1;
  for (uint32_t k = 0u; k < KIDO_KMS_SLOTS; k++) {
    uint32_t idx = (r->next_cursor + k) % KIDO_KMS_SLOTS;
    if (r->state[idx] == KIDO_KMS_SLOT_FREE) {
      r->next_cursor = (idx + 1u) % KIDO_KMS_SLOTS;
      return (int)idx;
    }
  }
  return -1;
}

bool kido_vk_kms_ring_mark_pending(kido_vk_kms_ring_t *r, uint32_t slot, bool sync_modeset) {
  if (!r || slot >= KIDO_KMS_SLOTS || r->state[slot] != KIDO_KMS_SLOT_FREE) return false;
  if (sync_modeset) {
    if (r->has_on_screen && r->on_screen_slot != slot) {
      r->state[r->on_screen_slot] = KIDO_KMS_SLOT_FREE;
    }
    r->state[slot] = KIDO_KMS_SLOT_ON_SCREEN;
    r->has_on_screen = true;
    r->on_screen_slot = slot;
    r->flips_submitted++;
    r->flips_completed++;
    return true;
  }
  if (r->has_pending) return false;
  r->state[slot] = KIDO_KMS_SLOT_PENDING;
  r->has_pending = true;
  r->pending_slot = slot;
  r->flips_submitted++;
  return true;
}

bool kido_vk_kms_ring_complete_flip(kido_vk_kms_ring_t *r, uint32_t slot) {
  if (!r || slot >= KIDO_KMS_SLOTS || !r->has_pending || r->pending_slot != slot) return false;
  if (r->state[slot] != KIDO_KMS_SLOT_PENDING) return false;
  if (r->has_on_screen && r->on_screen_slot != slot) {
    r->state[r->on_screen_slot] = KIDO_KMS_SLOT_FREE;
  }
  r->state[slot] = KIDO_KMS_SLOT_ON_SCREEN;
  r->has_on_screen = true;
  r->on_screen_slot = slot;
  r->has_pending = false;
  r->flips_completed++;
  return true;
}

void kido_vk_kms_ring_abort_pending(kido_vk_kms_ring_t *r, uint32_t slot) {
  if (!r || slot >= KIDO_KMS_SLOTS) return;
  if (r->has_pending && r->pending_slot == slot) {
    r->state[slot] = KIDO_KMS_SLOT_FREE;
    r->has_pending = false;
  }
}

void kido_vk_kms_slot_refs_init(kido_vk_kms_slot_refs_t *sr,
                                kido_vk_kms_release_cb release_cb,
                                void *release_ctx) {
  if (!sr) return;
  memset(sr, 0, sizeof(*sr));
  sr->release_cb = release_cb;
  sr->release_ctx = release_ctx;
}

void kido_vk_kms_slot_refs_release(kido_vk_kms_slot_refs_t *sr, uint32_t slot) {
  if (!sr || slot >= KIDO_KMS_SLOTS) return;
  void *bk = sr->slot_backing[slot];
  if (!bk) return;
  sr->slot_backing[slot] = NULL;
  if (sr->release_cb) {
    sr->release_cb(bk, sr->release_ctx);
  }
}

void kido_vk_kms_slot_refs_bind(kido_vk_kms_slot_refs_t *sr, uint32_t slot, void *backing) {
  if (!sr) return;
  if (slot >= KIDO_KMS_SLOTS) {
    if (backing && sr->release_cb) sr->release_cb(backing, sr->release_ctx);
    return;
  }
  if (sr->slot_backing[slot] != NULL) {
    kido_vk_kms_slot_refs_release(sr, slot);
  }
  sr->slot_backing[slot] = backing;
}

void kido_vk_kms_slot_refs_release_all(kido_vk_kms_slot_refs_t *sr) {
  if (!sr) return;
  for (uint32_t i = 0u; i < KIDO_KMS_SLOTS; i++) {
    kido_vk_kms_slot_refs_release(sr, i);
  }
}

void kido_vk_kms_clean_cpu_scanout(const void *ptr, size_t len) {
  if (!ptr || len == 0u) return;
#if defined(__aarch64__) && defined(__linux__)
  uint64_t ctr = 0ULL;
  __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
  size_t line = (size_t)(4u << ((ctr >> 16) & 0xFu));
  if (line < 16u || line > 256u) line = 64u;
  uintptr_t start = (uintptr_t)ptr & ~(uintptr_t)(line - 1u);
  uintptr_t end = (uintptr_t)ptr + len;
  for (uintptr_t p = start; p < end; p += line) {
    __asm__ volatile("dc cvac, %0" :: "r"(p) : "memory");
  }
  __asm__ volatile("dsb sy" ::: "memory");
#else
  (void)ptr;
  (void)len;
#endif
}
