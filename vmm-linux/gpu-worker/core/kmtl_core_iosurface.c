/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "kmtl_core_iosurface.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/random.h>
#endif

enum {
  KIDO_IOSURF_ROW_ALIGN = 16u,
  KIDO_IOSURF_TOKEN_MAX_TRIES = 16u,
};

static bool token_is_zero_ct(const uint8_t tok[KMTL_IOSURFACE_TOKEN_LEN]) {
  uint8_t acc = 0u;
  for (uint32_t i = 0u; i < KMTL_IOSURFACE_TOKEN_LEN; i++) {
    acc |= tok[i];
  }
  return acc == 0u;
}

static bool token_eq_ct(const uint8_t a[KMTL_IOSURFACE_TOKEN_LEN],
                        const uint8_t b[KMTL_IOSURFACE_TOKEN_LEN]) {
  uint8_t diff = 0u;
  for (uint32_t i = 0u; i < KMTL_IOSURFACE_TOKEN_LEN; i++) {
    diff |= (uint8_t)(a[i] ^ b[i]);
  }
  return diff == 0u;
}

static bool fill_csprng(uint8_t *buf, size_t len) {
  if (!buf || len == 0u) return false;
#if defined(__APPLE__)
  arc4random_buf(buf, len);
  return true;
#elif defined(__linux__)
  size_t off = 0u;
  while (off < len) {
    ssize_t r = getrandom(buf + off, len - off, 0u);
    if (r > 0) {
      off += (size_t)r;
      continue;
    }
    if (r < 0 && errno == EINTR) continue;
    if (r < 0 && errno == ENOSYS) break;
    return false;
  }
  if (off == len) return true;
#endif
  int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  size_t off2 = 0u;
  while (off2 < len) {
    ssize_t r = read(fd, buf + off2, len - off2);
    if (r > 0) {
      off2 += (size_t)r;
      continue;
    }
    if (r < 0 && errno == EINTR) continue;
    close(fd);
    return false;
  }
  close(fd);
  return true;
}

static bool entry_has_holder(const kido_vk_iosurf_entry_t *e, uint64_t handle) {
  for (size_t i = 0u; i < e->holder_count; i++) {
    if (e->holders[i].handle == handle) return true;
  }
  return false;
}

static bool entry_add_holder(kido_vk_iosurf_entry_t *e, uint64_t handle, uint32_t client_id) {
  for (size_t i = 0u; i < e->holder_count; i++) {
    if (e->holders[i].handle == handle) {
      e->holders[i].client_id = client_id;
      return true;
    }
  }
  if (e->holder_count == e->holder_cap) {
    size_t ncap = e->holder_cap ? (e->holder_cap * 2u) : 4u;
    if (ncap < e->holder_cap || ncap > SIZE_MAX / sizeof(*e->holders)) return false;
    kido_vk_iosurf_holder_t *nh =
        (kido_vk_iosurf_holder_t *)realloc(e->holders, ncap * sizeof(*nh));
    if (!nh) return false;
    e->holders = nh;
    e->holder_cap = ncap;
  }
  e->holders[e->holder_count].handle = handle;
  e->holders[e->holder_count].client_id = client_id;
  e->holder_count++;
  return true;
}

static void remove_entry_at(kido_vk_iosurf_table_t *tbl,
                            size_t idx,
                            kido_vk_iosurf_drop_fn drop_fn,
                            void *ctx) {
  void *bk = tbl->entries[idx].backing;
  free(tbl->entries[idx].holders);
  tbl->entries[idx].holders = NULL;
  tbl->entries[idx].holder_count = 0u;
  tbl->entries[idx].holder_cap = 0u;
  if (idx + 1u < tbl->count) {
    tbl->entries[idx] = tbl->entries[tbl->count - 1u];
  }
  memset(&tbl->entries[tbl->count - 1u], 0, sizeof(tbl->entries[0]));
  tbl->count--;
  if (drop_fn && bk) {
    drop_fn(bk, ctx);
  }
}

bool kido_vk_iosurf_table_init(kido_vk_iosurf_table_t *tbl,
                               uint32_t max_global,
                               uint32_t max_per_client) {
  if (!tbl) return false;
  memset(tbl, 0, sizeof(*tbl));
  tbl->max_global = max_global ? max_global : KMTL_MAX_IOSURF_GLOBAL;
  tbl->max_per_client = max_per_client ? max_per_client : KMTL_MAX_IOSURF_CLIENT;
  tbl->initialized = true;
  return true;
}

void kido_vk_iosurf_table_clear(kido_vk_iosurf_table_t *tbl,
                                kido_vk_iosurf_drop_fn drop_fn,
                                void *ctx) {
  if (!tbl || !tbl->initialized) return;
  while (tbl->count > 0u) {
    remove_entry_at(tbl, tbl->count - 1u, drop_fn, ctx);
  }
}

void kido_vk_iosurf_table_destroy(kido_vk_iosurf_table_t *tbl,
                                  kido_vk_iosurf_drop_fn drop_fn,
                                  void *ctx) {
  if (!tbl) return;
  kido_vk_iosurf_table_clear(tbl, drop_fn, ctx);
  free(tbl->entries);
  memset(tbl, 0, sizeof(*tbl));
}

uint32_t kido_vk_iosurf_compute_bpr(uint32_t width,
                                    uint32_t block_w,
                                    uint32_t block_bytes,
                                    uint32_t bpr_hint) {
  uint64_t bw = block_w ? (uint64_t)block_w : 1ULL;
  uint64_t bb = block_bytes ? (uint64_t)block_bytes : 4ULL;
  uint64_t w = (uint64_t)width;
  uint64_t blocks = (w + bw - 1ULL) / bw;
  uint64_t min_bpr = blocks * bb;
  uint64_t aligned =
      (min_bpr + (KIDO_IOSURF_ROW_ALIGN - 1ULL)) & ~(uint64_t)(KIDO_IOSURF_ROW_ALIGN - 1ULL);
  if (aligned > UINT32_MAX) aligned = UINT32_MAX;
  if (bpr_hint >= aligned) return bpr_hint;
  return (uint32_t)aligned;
}

size_t kido_vk_iosurf_count_client(const kido_vk_iosurf_table_t *tbl, uint32_t client_id) {
  if (!tbl || !tbl->initialized) return 0u;
  size_t n = 0u;
  for (size_t i = 0u; i < tbl->count; i++) {
    const kido_vk_iosurf_entry_t *e = &tbl->entries[i];
    for (size_t j = 0u; j < e->holder_count; j++) {
      if (e->holders[j].client_id == client_id) n++;
    }
  }
  return n;
}

static bool iosurf_grant_matches(const kido_vk_iosurf_meta_t *a,
                                 const kido_vk_iosurf_meta_t *b) {
  if (!a || !b) return false;
  uint32_t a_lcnt = a->level_count ? a->level_count : (a->mip_levels ? a->mip_levels : 1u);
  uint32_t b_lcnt = b->level_count ? b->level_count : (b->mip_levels ? b->mip_levels : 1u);
  uint32_t a_scnt = a->slice_count ? a->slice_count : (a->array_length ? a->array_length : 1u);
  uint32_t b_scnt = b->slice_count ? b->slice_count : (b->array_length ? b->array_length : 1u);
  return a->usage == b->usage &&
         a->pixel_format == b->pixel_format &&
         a->base_level == b->base_level &&
         a_lcnt == b_lcnt &&
         a->base_slice == b->base_slice &&
         a_scnt == b_scnt;
}

bool kido_vk_iosurf_attenuate_usage(uint32_t grant_usage,
                                    uint32_t usage_override,
                                    uint32_t *out_effective) {
  if (!out_effective) return false;
  if (usage_override == 0u) {
    *out_effective = grant_usage;
    return true;
  }
  if ((usage_override & ~grant_usage) != 0u) {
    return false;
  }
  *out_effective = usage_override;
  return true;
}

void kido_vk_iosurf_fill_info(const kido_vk_iosurf_entry_t *entry,
                              struct kmtl_iosurface_info *out_info) {
  if (!out_info) return;
  memset(out_info, 0, sizeof(*out_info));
  if (!entry) return;
  memcpy(out_info->token, entry->token, KMTL_IOSURFACE_TOKEN_LEN);
  out_info->width = entry->meta.width;
  out_info->height = entry->meta.height;
  out_info->pixel_format = entry->meta.pixel_format;
  out_info->bytes_per_row = entry->meta.bytes_per_row;
  out_info->texture_type = entry->meta.texture_type;
  out_info->storage_mode = entry->meta.storage_mode;
  out_info->usage = entry->meta.usage;
  out_info->flags = entry->meta.flags;
}

kido_vk_iosurf_entry_t *kido_vk_iosurf_lookup_token(kido_vk_iosurf_table_t *tbl,
                                                    const uint8_t token[KMTL_IOSURFACE_TOKEN_LEN]) {
  if (!tbl || !tbl->initialized || !token || token_is_zero_ct(token)) return NULL;
  kido_vk_iosurf_entry_t *match = NULL;
  for (size_t i = 0u; i < tbl->count; i++) {
    if (token_eq_ct(tbl->entries[i].token, token)) {
      match = &tbl->entries[i];
    }
  }
  return match;
}

int32_t kido_vk_iosurf_export(kido_vk_iosurf_table_t *tbl,
                              uint64_t handle,
                              uint32_t client_id,
                              void *backing,
                              const kido_vk_iosurf_meta_t *meta,
                              kido_vk_iosurf_entry_t **out_entry,
                              bool *out_took_ref) {
  if (out_entry) *out_entry = NULL;
  if (out_took_ref) *out_took_ref = false;
  if (!tbl || !tbl->initialized || handle == 0u || !backing || !meta) {
    return KMTL_ERR_INVALID_HANDLE;
  }

  /* Reuse an existing grant entry ONLY if this exact handle is already bound to it
   * OR the underlying backing, view range, pixel format, and usage rights match identically.
   * Never let a narrower handle recover a broader grant token via backing pointer equality. */
  kido_vk_iosurf_entry_t *existing = NULL;
  for (size_t i = 0u; i < tbl->count; i++) {
    if (entry_has_holder(&tbl->entries[i], handle) &&
        tbl->entries[i].backing == backing &&
        iosurf_grant_matches(&tbl->entries[i].meta, meta)) {
      existing = &tbl->entries[i];
      break;
    }
  }
  if (!existing) {
    for (size_t i = 0u; i < tbl->count; i++) {
      if (tbl->entries[i].backing == backing &&
          iosurf_grant_matches(&tbl->entries[i].meta, meta)) {
        existing = &tbl->entries[i];
        break;
      }
    }
  }
  if (existing) {
    if (!entry_has_holder(existing, handle)) {
      if (tbl->max_per_client > 0u &&
          kido_vk_iosurf_count_client(tbl, client_id) >= tbl->max_per_client) {
        return KMTL_ERR_NOMEM;
      }
      if (!entry_add_holder(existing, handle, client_id)) {
        return KMTL_ERR_NOMEM;
      }
    }
    if (out_entry) *out_entry = existing;
    return KMTL_OK;
  }

  if ((tbl->max_global > 0u && tbl->count >= tbl->max_global) ||
      (tbl->max_per_client > 0u &&
       kido_vk_iosurf_count_client(tbl, client_id) >= tbl->max_per_client)) {
    return KMTL_ERR_NOMEM;
  }

  uint8_t tok[KMTL_IOSURFACE_TOKEN_LEN];
  bool got_tok = false;
  for (uint32_t attempt = 0u; attempt < KIDO_IOSURF_TOKEN_MAX_TRIES; attempt++) {
    if (!fill_csprng(tok, sizeof(tok))) return KMTL_ERR_IO;
    if (token_is_zero_ct(tok)) continue;
    if (!kido_vk_iosurf_lookup_token(tbl, tok)) {
      got_tok = true;
      break;
    }
  }
  if (!got_tok) return KMTL_ERR_IO;

  if (tbl->count == tbl->cap) {
    size_t ncap = tbl->cap ? (tbl->cap * 2u) : 32u;
    if (ncap < tbl->cap || ncap > SIZE_MAX / sizeof(*tbl->entries)) return KMTL_ERR_NOMEM;
    kido_vk_iosurf_entry_t *ne =
        (kido_vk_iosurf_entry_t *)realloc(tbl->entries, ncap * sizeof(*ne));
    if (!ne) return KMTL_ERR_NOMEM;
    memset(ne + tbl->cap, 0, (ncap - tbl->cap) * sizeof(*ne));
    tbl->entries = ne;
    tbl->cap = ncap;
  }

  kido_vk_iosurf_entry_t *e = &tbl->entries[tbl->count];
  memset(e, 0, sizeof(*e));
  memcpy(e->token, tok, sizeof(tok));
  e->backing = backing;
  e->meta = *meta;
  if (!entry_add_holder(e, handle, client_id)) {
    memset(e, 0, sizeof(*e));
    return KMTL_ERR_NOMEM;
  }
  tbl->count++;
  if (out_entry) *out_entry = e;
  if (out_took_ref) *out_took_ref = true;
  return KMTL_OK;
}

int32_t kido_vk_iosurf_attach_holder(kido_vk_iosurf_table_t *tbl,
                                     kido_vk_iosurf_entry_t *entry,
                                     uint64_t new_handle,
                                     uint32_t client_id) {
  if (!tbl || !tbl->initialized || !entry || new_handle == 0u) {
    return KMTL_ERR_INVALID_HANDLE;
  }
  if (!entry_has_holder(entry, new_handle)) {
    if (tbl->max_per_client > 0u &&
        kido_vk_iosurf_count_client(tbl, client_id) >= tbl->max_per_client) {
      return KMTL_ERR_NOMEM;
    }
    if (!entry_add_holder(entry, new_handle, client_id)) {
      return KMTL_ERR_NOMEM;
    }
  }
  return KMTL_OK;
}

int32_t kido_vk_iosurf_restore_entry(kido_vk_iosurf_table_t *tbl,
                                     const uint8_t token[KMTL_IOSURFACE_TOKEN_LEN],
                                     void *backing,
                                     const kido_vk_iosurf_meta_t *meta,
                                     const kido_vk_iosurf_holder_t *holders,
                                     size_t holder_count,
                                     bool *out_took_ref) {
  if (out_took_ref) *out_took_ref = false;
  if (!tbl || !tbl->initialized || !token || token_is_zero_ct(token) || !backing || !meta ||
      !holders || holder_count == 0u) {
    return KMTL_ERR_INVAL;
  }
  if (kido_vk_iosurf_lookup_token(tbl, token) != NULL) {
    return KMTL_ERR_INVAL;
  }
  for (size_t i = 0u; i < tbl->count; i++) {
    if (tbl->entries[i].backing == backing &&
        iosurf_grant_matches(&tbl->entries[i].meta, meta)) {
      return KMTL_ERR_INVAL;
    }
  }
  if (tbl->max_global > 0u && tbl->count >= tbl->max_global) {
    return KMTL_ERR_NOMEM;
  }
  for (size_t i = 0u; i < holder_count; i++) {
    if (holders[i].handle == 0u) return KMTL_ERR_INVAL;
    for (size_t j = 0u; j < i; j++) {
      if (holders[j].handle == holders[i].handle) return KMTL_ERR_INVAL;
    }
    for (size_t eidx = 0u; eidx < tbl->count; eidx++) {
      if (entry_has_holder(&tbl->entries[eidx], holders[i].handle) &&
          tbl->entries[eidx].backing != backing) {
        return KMTL_ERR_INVAL;
      }
    }
    if (tbl->max_per_client > 0u) {
      size_t existing_for_cid = kido_vk_iosurf_count_client(tbl, holders[i].client_id);
      size_t added_for_cid = 0u;
      for (size_t j = 0u; j <= i; j++) {
        if (holders[j].client_id == holders[i].client_id) added_for_cid++;
      }
      if (existing_for_cid + added_for_cid > tbl->max_per_client) {
        return KMTL_ERR_NOMEM;
      }
    }
  }
  if (tbl->count == tbl->cap) {
    size_t ncap = tbl->cap ? (tbl->cap * 2u) : 32u;
    if (ncap < tbl->cap || ncap > SIZE_MAX / sizeof(*tbl->entries)) return KMTL_ERR_NOMEM;
    kido_vk_iosurf_entry_t *ne =
        (kido_vk_iosurf_entry_t *)realloc(tbl->entries, ncap * sizeof(*ne));
    if (!ne) return KMTL_ERR_NOMEM;
    memset(ne + tbl->cap, 0, (ncap - tbl->cap) * sizeof(*ne));
    tbl->entries = ne;
    tbl->cap = ncap;
  }
  kido_vk_iosurf_entry_t *e = &tbl->entries[tbl->count];
  memset(e, 0, sizeof(*e));
  memcpy(e->token, token, KMTL_IOSURFACE_TOKEN_LEN);
  e->backing = backing;
  e->meta = *meta;
  for (size_t i = 0u; i < holder_count; i++) {
    if (!entry_add_holder(e, holders[i].handle, holders[i].client_id)) {
      free(e->holders);
      memset(e, 0, sizeof(*e));
      return KMTL_ERR_NOMEM;
    }
  }
  tbl->count++;
  if (out_took_ref) *out_took_ref = true;
  return KMTL_OK;
}

void kido_vk_iosurf_release_handle(kido_vk_iosurf_table_t *tbl,
                                   uint64_t handle,
                                   kido_vk_iosurf_drop_fn drop_fn,
                                   void *ctx) {
  if (!tbl || !tbl->initialized || handle == 0u) return;
  size_t i = 0u;
  while (i < tbl->count) {
    kido_vk_iosurf_entry_t *e = &tbl->entries[i];
    bool removed_entry = false;
    for (size_t j = 0u; j < e->holder_count; j++) {
      if (e->holders[j].handle == handle) {
        if (j + 1u < e->holder_count) {
          e->holders[j] = e->holders[e->holder_count - 1u];
        }
        e->holder_count--;
        if (e->holder_count == 0u) {
          remove_entry_at(tbl, i, drop_fn, ctx);
          removed_entry = true;
        }
        break;
      }
    }
    if (!removed_entry) i++;
  }
}

void kido_vk_iosurf_release_client(kido_vk_iosurf_table_t *tbl,
                                   uint32_t client_id,
                                   kido_vk_iosurf_drop_fn drop_fn,
                                   void *ctx) {
  if (!tbl || !tbl->initialized) return;
  size_t i = 0u;
  while (i < tbl->count) {
    kido_vk_iosurf_entry_t *e = &tbl->entries[i];
    size_t j = 0u;
    while (j < e->holder_count) {
      if (e->holders[j].client_id == client_id) {
        if (j + 1u < e->holder_count) {
          e->holders[j] = e->holders[e->holder_count - 1u];
        }
        e->holder_count--;
      } else {
        j++;
      }
    }
    if (e->holder_count == 0u) {
      remove_entry_at(tbl, i, drop_fn, ctx);
    } else {
      i++;
    }
  }
}
