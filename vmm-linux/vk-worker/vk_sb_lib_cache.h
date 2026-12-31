/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Bounded LRU cache of resident binary shader libraries inside the isolated
 * AIR compiler sandbox process, plus per-client sandbox pool slot selection.
 * Kept OS- and Vulkan-free so standalone C11 host unit tests can verify
 * eviction, byte budgets, and strict client isolation directly.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define KIDO_AIR_SB_LIB_CACHE_SLOTS 8u
#define KIDO_AIR_SB_LIB_CACHE_MAX_BYTES (128u * 1024u * 1024u)
#define KIDO_AIR_SB_POOL_CAP 4u

typedef struct {
  uint64_t lib_id;
  uint8_t *data;
  size_t len;
  uint64_t last_used;
} kido_sb_lib_entry_t;

typedef struct {
  kido_sb_lib_entry_t slots[KIDO_AIR_SB_LIB_CACHE_SLOTS];
  size_t total_bytes;
  size_t max_bytes;
  uint64_t use_clock;
} kido_sb_lib_cache_t;

static inline void kido_sb_lib_cache_init(kido_sb_lib_cache_t *c, size_t max_bytes) {
  if (!c) return;
  memset(c, 0, sizeof(*c));
  c->max_bytes = max_bytes ? max_bytes : KIDO_AIR_SB_LIB_CACHE_MAX_BYTES;
}

static inline void kido_sb_lib_cache_destroy(kido_sb_lib_cache_t *c) {
  if (!c) return;
  for (size_t i = 0u; i < KIDO_AIR_SB_LIB_CACHE_SLOTS; i++) {
    free(c->slots[i].data);
    c->slots[i].data = NULL;
    c->slots[i].len = 0u;
    c->slots[i].lib_id = 0ULL;
    c->slots[i].last_used = 0ULL;
  }
  c->total_bytes = 0u;
}

static inline const uint8_t *kido_sb_lib_cache_get(kido_sb_lib_cache_t *c,
                                                   uint64_t lib_id,
                                                   size_t *out_len) {
  if (out_len) *out_len = 0u;
  if (!c || lib_id == 0ULL) return NULL;
  for (size_t i = 0u; i < KIDO_AIR_SB_LIB_CACHE_SLOTS; i++) {
    if (c->slots[i].lib_id == lib_id && c->slots[i].data != NULL) {
      c->slots[i].last_used = ++c->use_clock;
      if (out_len) *out_len = c->slots[i].len;
      return c->slots[i].data;
    }
  }
  return NULL;
}

static inline bool kido_sb_lib_cache_remove(kido_sb_lib_cache_t *c, uint64_t lib_id) {
  if (!c || lib_id == 0ULL) return false;
  for (size_t i = 0u; i < KIDO_AIR_SB_LIB_CACHE_SLOTS; i++) {
    if (c->slots[i].lib_id == lib_id && c->slots[i].data != NULL) {
      if (c->total_bytes >= c->slots[i].len) c->total_bytes -= c->slots[i].len;
      else c->total_bytes = 0u;
      free(c->slots[i].data);
      c->slots[i].data = NULL;
      c->slots[i].len = 0u;
      c->slots[i].lib_id = 0ULL;
      c->slots[i].last_used = 0ULL;
      return true;
    }
  }
  return false;
}

/*
 * Evict the least-recently-used occupied slot. Returns false if cache is empty.
 */
static inline bool kido_sb_lib_cache_evict_lru(kido_sb_lib_cache_t *c) {
  if (!c) return false;
  size_t lru = KIDO_AIR_SB_LIB_CACHE_SLOTS;
  for (size_t i = 0u; i < KIDO_AIR_SB_LIB_CACHE_SLOTS; i++) {
    if (!c->slots[i].data) continue;
    if (lru == KIDO_AIR_SB_LIB_CACHE_SLOTS || c->slots[i].last_used < c->slots[lru].last_used) {
      lru = i;
    }
  }
  if (lru == KIDO_AIR_SB_LIB_CACHE_SLOTS) return false;
  if (c->total_bytes >= c->slots[lru].len) c->total_bytes -= c->slots[lru].len;
  else c->total_bytes = 0u;
  free(c->slots[lru].data);
  c->slots[lru].data = NULL;
  c->slots[lru].len = 0u;
  c->slots[lru].lib_id = 0ULL;
  c->slots[lru].last_used = 0ULL;
  return true;
}

/*
 * Take ownership of a heap-allocated library buffer (*io_data) under lib_id.
 * On true return, *io_data is set to NULL (ownership transferred to cache).
 * On false return (lib_id == 0 or len > max_bytes), caller retains *io_data.
 */
static inline bool kido_sb_lib_cache_put_owned(kido_sb_lib_cache_t *c,
                                               uint64_t lib_id,
                                               uint8_t **io_data,
                                               size_t len) {
  if (!c || lib_id == 0ULL || !io_data || !*io_data || len == 0u || len > c->max_bytes) {
    return false;
  }
  (void)kido_sb_lib_cache_remove(c, lib_id);
  while (c->total_bytes > c->max_bytes - len) {
    if (!kido_sb_lib_cache_evict_lru(c)) return false;
  }
  size_t dst = KIDO_AIR_SB_LIB_CACHE_SLOTS;
  for (size_t i = 0u; i < KIDO_AIR_SB_LIB_CACHE_SLOTS; i++) {
    if (!c->slots[i].data) {
      dst = i;
      break;
    }
  }
  if (dst == KIDO_AIR_SB_LIB_CACHE_SLOTS) {
    if (!kido_sb_lib_cache_evict_lru(c)) return false;
    for (size_t i = 0u; i < KIDO_AIR_SB_LIB_CACHE_SLOTS; i++) {
      if (!c->slots[i].data) {
        dst = i;
        break;
      }
    }
    if (dst == KIDO_AIR_SB_LIB_CACHE_SLOTS) return false;
  }
  c->slots[dst].lib_id = lib_id;
  c->slots[dst].data = *io_data;
  c->slots[dst].len = len;
  c->slots[dst].last_used = ++c->use_clock;
  c->total_bytes += len;
  *io_data = NULL;
  return true;
}

typedef struct {
  bool alive;
  uint32_t client_id;
  uint64_t last_used;
} kido_sb_pool_meta_t;

/*
 * Select a sandbox pool slot for client_id while enforcing strict per-client
 * isolation (two distinct clients never share a process, and client_id == 0u
 * internal/checkpoint fallback compiles never reuse a prior process):
 *   - If client_id != 0u and a live slot matches client_id, reuse it (*out_reuse = true).
 *   - If client_id == 0u and a live slot already has client_id == 0u, evict it in-place
 *     (*out_evict = true) so unkeyed/internal compiles stay isolated without consuming extra slots.
 *   - Otherwise pick a free slot (*out_reuse = false, *out_evict = false).
 *   - Otherwise select the LRU live slot to kill and respawn (*out_evict = true).
 */
static inline size_t kido_sb_pool_select_slot(const kido_sb_pool_meta_t *slots,
                                              size_t cap,
                                              uint32_t client_id,
                                              bool *out_reuse,
                                              bool *out_evict) {
  if (out_reuse) *out_reuse = false;
  if (out_evict) *out_evict = false;
  if (!slots || cap == 0u) return 0u;

  if (client_id != 0u) {
    for (size_t i = 0u; i < cap; i++) {
      if (slots[i].alive && slots[i].client_id == client_id) {
        if (out_reuse) *out_reuse = true;
        return i;
      }
    }
  } else {
    for (size_t i = 0u; i < cap; i++) {
      if (slots[i].alive && slots[i].client_id == 0u) {
        if (out_evict) *out_evict = true;
        return i;
      }
    }
  }
  for (size_t i = 0u; i < cap; i++) {
    if (!slots[i].alive) {
      return i;
    }
  }
  size_t lru = 0u;
  for (size_t i = 1u; i < cap; i++) {
    if (slots[i].last_used < slots[lru].last_used) lru = i;
  }
  if (out_evict) *out_evict = true;
  return lru;
}
