/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kmtl_surface.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

/* Supported CAMetalLayer / displayable MTLPixelFormat raw values. */
enum {
  KMTL_PF_RGBA8_UNORM = 70,
  KMTL_PF_RGBA8_UNORM_SRGB = 71,
  KMTL_PF_BGRA8_UNORM = 80,
  KMTL_PF_BGRA8_UNORM_SRGB = 81,
  KMTL_PF_RGB10A2_UNORM = 90,
  KMTL_PF_BGR10A2_UNORM = 94,
  KMTL_PF_RGBA16_FLOAT = 115,
  KMTL_PF_BGRA10_XR = 552,
  KMTL_PF_BGRA10_XR_SRGB = 553,
  KMTL_PF_BGR10_XR = 554,
  KMTL_PF_BGR10_XR_SRGB = 555,
};

bool kmtl_surface_valid_pixel_format(uint32_t pixel_format) {
  switch (pixel_format) {
  case KMTL_PF_RGBA8_UNORM:
  case KMTL_PF_RGBA8_UNORM_SRGB:
  case KMTL_PF_BGRA8_UNORM:
  case KMTL_PF_BGRA8_UNORM_SRGB:
  case KMTL_PF_RGB10A2_UNORM:
  case KMTL_PF_BGR10A2_UNORM:
  case KMTL_PF_RGBA16_FLOAT:
  case KMTL_PF_BGRA10_XR:
  case KMTL_PF_BGRA10_XR_SRGB:
  case KMTL_PF_BGR10_XR:
  case KMTL_PF_BGR10_XR_SRGB:
    return true;
  default:
    return false;
  }
}

uint32_t kmtl_surface_clamp_drawable_count(uint32_t requested) {
  if (requested == 0) return KMTL_SURFACE_DEFAULT_DRAWABLES;
  if (requested < 2u) return 2u;
  if (requested > KMTL_MAX_SWAPCHAIN_DRAWABLES) return KMTL_MAX_SWAPCHAIN_DRAWABLES;
  return requested;
}

bool kmtl_display_parse_size(const char *s, uint32_t *w_out, uint32_t *h_out) {
  if (!s || !s[0]) return false;
  const char *sep = strchr(s, 'x');
  if (!sep) sep = strchr(s, 'X');
  if (!sep || sep == s || sep[1] == '\0') return false;
  if (strchr(sep + 1, 'x') || strchr(sep + 1, 'X')) return false;

  for (const char *p = s; p < sep; p++) {
    if (*p < '0' || *p > '9') return false;
  }
  for (const char *p = sep + 1; *p; p++) {
    if (*p < '0' || *p > '9') return false;
  }

  errno = 0;
  char *endW = NULL;
  unsigned long long w = strtoull(s, &endW, 10);
  if (errno != 0 || endW != sep) return false;

  errno = 0;
  char *endH = NULL;
  unsigned long long h = strtoull(sep + 1, &endH, 10);
  if (errno != 0 || !endH || *endH != '\0') return false;

  if (w < KMTL_DISPLAY_MIN_DIM || w > KMTL_DISPLAY_MAX_DIM ||
      h < KMTL_DISPLAY_MIN_DIM || h > KMTL_DISPLAY_MAX_DIM) {
    return false;
  }
  if (w_out) *w_out = (uint32_t)w;
  if (h_out) *h_out = (uint32_t)h;
  return true;
}

bool kmtl_surface_table_init(kmtl_surface_table_t *t, kmtl_surface_release_fn release_fn) {
  if (!t) return false;
  memset(t, 0, sizeof(*t));
  t->cap = 16u;
  t->max_per_client = 0u; /* Unlimited OSS default unless quota configured. */
  t->items = (kmtl_surface_t *)calloc(t->cap, sizeof(kmtl_surface_t));
  if (!t->items) {
    t->cap = 0;
    return false;
  }
  t->release_fn = release_fn;
  return true;
}

void kmtl_surface_table_set_quota(kmtl_surface_table_t *t, uint32_t max_per_client) {
  if (!t) return;
  t->max_per_client = max_per_client;
}

void kmtl_surface_table_clear(kmtl_surface_table_t *t) {
  if (!t || !t->items) return;
  if (t->release_fn) {
    for (uint32_t i = 0; i < t->count; i++) {
      t->release_fn(&t->items[i]);
    }
  }
  memset(t->items, 0, (size_t)t->cap * sizeof(kmtl_surface_t));
  t->count = 0;
}

void kmtl_surface_table_destroy(kmtl_surface_table_t *t) {
  if (!t) return;
  kmtl_surface_table_clear(t);
  free(t->items);
  t->items = NULL;
  t->cap = 0;
  t->count = 0;
}

uint32_t kmtl_surface_count_client(const kmtl_surface_table_t *t, uint32_t client_id) {
  if (!t || !t->items) return 0;
  uint32_t n = 0;
  for (uint32_t i = 0; i < t->count; i++) {
    if (t->items[i].client_id == client_id) n++;
  }
  return n;
}

kmtl_surface_t *kmtl_surface_find(kmtl_surface_table_t *t, uint64_t handle, uint32_t client_id) {
  if (!t || !t->items || handle == 0) return NULL;
  for (uint32_t i = 0; i < t->count; i++) {
    if (t->items[i].handle == handle) {
      if (client_id != 0 && t->items[i].client_id != client_id) return NULL;
      return &t->items[i];
    }
  }
  return NULL;
}

kmtl_surface_t *kmtl_surface_create(kmtl_surface_table_t *t,
                                    uint64_t handle,
                                    uint32_t client_id,
                                    uint32_t width,
                                    uint32_t height,
                                    uint32_t pixel_format,
                                    uint32_t drawable_count,
                                    bool framebuffer_only,
                                    bool display_sync,
                                    const uint64_t *tex_handles) {
  if (!t || !t->items || handle == 0 || client_id == 0 || !tex_handles) return NULL;
  if (width == 0 || height == 0 || width > KMTL_SURFACE_MAX_DIM || height > KMTL_SURFACE_MAX_DIM) {
    return NULL;
  }
  if (!kmtl_surface_valid_pixel_format(pixel_format)) return NULL;
  if (drawable_count < 2u || drawable_count > KMTL_MAX_SWAPCHAIN_DRAWABLES) return NULL;
  if (kmtl_surface_find(t, handle, 0) != NULL) return NULL;
  if (t->max_per_client > 0u && kmtl_surface_count_client(t, client_id) >= t->max_per_client) {
    return NULL;
  }

  for (uint32_t i = 0; i < drawable_count; i++) {
    if (tex_handles[i] == 0) return NULL;
  }

  if (t->count == t->cap) {
    if (t->cap > (UINT32_MAX / 2u)) return NULL;
    uint32_t nc = t->cap ? (t->cap * 2u) : 16u;
    if ((size_t)nc > SIZE_MAX / sizeof(kmtl_surface_t)) return NULL;
    kmtl_surface_t *ni = (kmtl_surface_t *)realloc(t->items, (size_t)nc * sizeof(kmtl_surface_t));
    if (!ni) return NULL;
    memset(ni + t->cap, 0, (size_t)(nc - t->cap) * sizeof(kmtl_surface_t));
    t->items = ni;
    t->cap = nc;
  }

  kmtl_surface_t *s = &t->items[t->count++];
  memset(s, 0, sizeof(*s));
  s->handle = handle;
  s->client_id = client_id;
  s->width = width;
  s->height = height;
  s->pixel_format = pixel_format;
  s->drawable_count = drawable_count;
  s->framebuffer_only = framebuffer_only;
  s->display_sync = display_sync;
  s->generation = 1u;
  s->next_drawable_id = 0;
  s->cursor = 0;
  for (uint32_t i = 0; i < drawable_count; i++) {
    s->slots[i].tex_handle = tex_handles[i];
    s->slots[i].drawable_id = 0;
    s->slots[i].state = KMTL_SWAP_SLOT_FREE;
    s->slots[i].generation = s->generation;
  }
  return s;
}

kmtl_surface_t *kmtl_surface_restore(kmtl_surface_table_t *t, const kmtl_surface_t *src) {
  if (!t || !src || src->drawable_count < 2u || src->drawable_count > KMTL_MAX_SWAPCHAIN_DRAWABLES) {
    return NULL;
  }
  uint64_t tex_handles[KMTL_MAX_SWAPCHAIN_DRAWABLES] = {0};
  for (uint32_t i = 0; i < src->drawable_count; i++) {
    tex_handles[i] = src->slots[i].tex_handle;
  }
  kmtl_surface_t *s = kmtl_surface_create(t, src->handle, src->client_id, src->width, src->height,
                                          src->pixel_format, src->drawable_count,
                                          src->framebuffer_only, src->display_sync, tex_handles);
  if (!s) return NULL;
  s->generation = src->generation ? src->generation : 1u;
  s->next_drawable_id = src->next_drawable_id;
  s->cursor = src->cursor % src->drawable_count;
  for (uint32_t i = 0; i < src->drawable_count; i++) {
    uint32_t st = src->slots[i].state;
    if (st == KMTL_SWAP_SLOT_PRESENTING) st = KMTL_SWAP_SLOT_FREE;
    s->slots[i].state = (st == KMTL_SWAP_SLOT_ACQUIRED) ? KMTL_SWAP_SLOT_ACQUIRED : KMTL_SWAP_SLOT_FREE;
    s->slots[i].drawable_id = (s->slots[i].state == KMTL_SWAP_SLOT_ACQUIRED) ? src->slots[i].drawable_id : 0;
    s->slots[i].generation = src->slots[i].generation ? src->slots[i].generation : s->generation;
  }
  return s;
}

bool kmtl_surface_reconfigure(kmtl_surface_t *s,
                              uint32_t width,
                              uint32_t height,
                              uint32_t pixel_format,
                              uint32_t drawable_count,
                              bool framebuffer_only,
                              bool display_sync,
                              const uint64_t *new_tex_handles,
                              uint64_t *old_tex_handles_out,
                              uint32_t *old_count_out) {
  if (!s) return false;
  if (old_count_out) *old_count_out = 0;
  if (width == 0 || height == 0 || width > KMTL_SURFACE_MAX_DIM || height > KMTL_SURFACE_MAX_DIM) {
    return false;
  }
  if (!kmtl_surface_valid_pixel_format(pixel_format)) return false;
  if (drawable_count < 2u || drawable_count > KMTL_MAX_SWAPCHAIN_DRAWABLES) return false;

  if (!new_tex_handles) {
    /* Metadata-only update (e.g. display_sync toggle) without rebuilding swapchain. */
    if (width != s->width || height != s->height || pixel_format != s->pixel_format ||
        drawable_count != s->drawable_count || framebuffer_only != s->framebuffer_only) {
      return false;
    }
    s->display_sync = display_sync;
    return true;
  }

  for (uint32_t i = 0; i < drawable_count; i++) {
    if (new_tex_handles[i] == 0) return false;
  }

  uint32_t old_n = s->drawable_count;
  if (old_n > KMTL_MAX_SWAPCHAIN_DRAWABLES) old_n = KMTL_MAX_SWAPCHAIN_DRAWABLES;
  if (old_tex_handles_out) {
    for (uint32_t i = 0; i < old_n; i++) {
      old_tex_handles_out[i] = s->slots[i].tex_handle;
    }
  }
  if (old_count_out) *old_count_out = old_n;

  s->generation++;
  if (s->generation == 0) s->generation = 1u;
  s->width = width;
  s->height = height;
  s->pixel_format = pixel_format;
  s->drawable_count = drawable_count;
  s->framebuffer_only = framebuffer_only;
  s->display_sync = display_sync;
  s->cursor = 0;
  memset(s->slots, 0, sizeof(s->slots));
  for (uint32_t i = 0; i < drawable_count; i++) {
    s->slots[i].tex_handle = new_tex_handles[i];
    s->slots[i].drawable_id = 0;
    s->slots[i].state = KMTL_SWAP_SLOT_FREE;
    s->slots[i].generation = s->generation;
  }
  return true;
}

bool kmtl_surface_acquire(kmtl_surface_t *s,
                          uint32_t *slot_idx_out,
                          uint64_t *drawable_id_out,
                          uint64_t *tex_handle_out) {
  if (!s || s->drawable_count == 0) return false;
  for (uint32_t k = 0; k < s->drawable_count; k++) {
    uint32_t idx = (s->cursor + k) % s->drawable_count;
    if (s->slots[idx].state == KMTL_SWAP_SLOT_FREE) {
      uint64_t did = ++s->next_drawable_id;
      if (did == 0) did = ++s->next_drawable_id;
      s->slots[idx].state = KMTL_SWAP_SLOT_ACQUIRED;
      s->slots[idx].drawable_id = did;
      s->cursor = (idx + 1u) % s->drawable_count;
      if (slot_idx_out) *slot_idx_out = idx;
      if (drawable_id_out) *drawable_id_out = did;
      if (tex_handle_out) *tex_handle_out = s->slots[idx].tex_handle;
      return true;
    }
  }
  return false;
}

bool kmtl_surface_has_presenting(const kmtl_surface_t *s) {
  if (!s) return false;
  for (uint32_t i = 0; i < s->drawable_count; i++) {
    if (s->slots[i].state == KMTL_SWAP_SLOT_PRESENTING) return true;
  }
  return false;
}

bool kmtl_surface_validate_present(const kmtl_surface_t *s,
                                   uint64_t drawable_id,
                                   uint32_t *slot_idx_out,
                                   uint64_t *tex_handle_out) {
  if (!s || drawable_id == 0) return false;
  for (uint32_t i = 0; i < s->drawable_count; i++) {
    if (s->slots[i].state == KMTL_SWAP_SLOT_ACQUIRED &&
        s->slots[i].drawable_id == drawable_id) {
      if (slot_idx_out) *slot_idx_out = i;
      if (tex_handle_out) *tex_handle_out = s->slots[i].tex_handle;
      return true;
    }
  }
  return false;
}

bool kmtl_surface_begin_present(kmtl_surface_t *s,
                                uint64_t drawable_id,
                                uint32_t *slot_idx_out,
                                uint64_t *tex_handle_out,
                                uint32_t *slot_gen_out) {
  uint32_t idx = 0;
  uint64_t tex = 0;
  if (!kmtl_surface_validate_present(s, drawable_id, &idx, &tex)) return false;
  s->slots[idx].state = KMTL_SWAP_SLOT_PRESENTING;
  if (slot_idx_out) *slot_idx_out = idx;
  if (tex_handle_out) *tex_handle_out = tex;
  if (slot_gen_out) *slot_gen_out = s->slots[idx].generation;
  return true;
}

bool kmtl_surface_discard(kmtl_surface_t *s, uint64_t drawable_id) {
  uint32_t idx = 0;
  if (!kmtl_surface_validate_present(s, drawable_id, &idx, NULL)) return false;
  s->slots[idx].state = KMTL_SWAP_SLOT_FREE;
  s->slots[idx].drawable_id = 0;
  return true;
}

bool kmtl_surface_finish_present(kmtl_surface_t *s, uint32_t slot_idx, uint32_t slot_gen) {
  if (!s || slot_idx >= s->drawable_count) return false;
  if (s->slots[slot_idx].generation != slot_gen) return false;
  if (s->slots[slot_idx].state != KMTL_SWAP_SLOT_PRESENTING) return false;
  s->slots[slot_idx].state = KMTL_SWAP_SLOT_FREE;
  s->slots[slot_idx].drawable_id = 0;
  return true;
}

bool kmtl_surface_destroy(kmtl_surface_table_t *t,
                          uint64_t handle,
                          uint32_t client_id,
                          uint64_t *old_tex_handles_out,
                          uint32_t *old_count_out) {
  if (old_count_out) *old_count_out = 0;
  if (!t || !t->items || handle == 0) return false;
  for (uint32_t i = 0; i < t->count; i++) {
    if (t->items[i].handle == handle) {
      if (client_id != 0 && t->items[i].client_id != client_id) return false;
      kmtl_surface_t *s = &t->items[i];
      uint32_t old_n = s->drawable_count;
      if (old_n > KMTL_MAX_SWAPCHAIN_DRAWABLES) old_n = KMTL_MAX_SWAPCHAIN_DRAWABLES;
      if (old_tex_handles_out) {
        for (uint32_t k = 0; k < old_n; k++) {
          old_tex_handles_out[k] = s->slots[k].tex_handle;
        }
      }
      if (old_count_out) *old_count_out = old_n;
      if (t->release_fn) t->release_fn(s);
      if (i + 1u < t->count) {
        t->items[i] = t->items[t->count - 1u];
      }
      memset(&t->items[t->count - 1u], 0, sizeof(kmtl_surface_t));
      t->count--;
      return true;
    }
  }
  return false;
}

void kmtl_surface_close_client(kmtl_surface_table_t *t,
                               uint32_t client_id,
                               void (*drop_tex_cb)(uint64_t tex_handle, void *ctx),
                               void *ctx) {
  if (!t || !t->items || client_id == 0) return;
  uint32_t i = 0;
  while (i < t->count) {
    if (t->items[i].client_id == client_id) {
      kmtl_surface_t *s = &t->items[i];
      uint32_t n = s->drawable_count;
      if (n > KMTL_MAX_SWAPCHAIN_DRAWABLES) n = KMTL_MAX_SWAPCHAIN_DRAWABLES;
      if (drop_tex_cb) {
        for (uint32_t k = 0; k < n; k++) {
          if (s->slots[k].tex_handle != 0) drop_tex_cb(s->slots[k].tex_handle, ctx);
        }
      }
      if (t->release_fn) t->release_fn(s);
      if (i + 1u < t->count) {
        t->items[i] = t->items[t->count - 1u];
      }
      memset(&t->items[t->count - 1u], 0, sizeof(kmtl_surface_t));
      t->count--;
    } else {
      i++;
    }
  }
}
