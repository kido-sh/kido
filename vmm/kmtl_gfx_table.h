/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * O(1) open-addressing handle table using Fibonacci hashing and backward-shift
 * deletion (zero tombstones, zero allocations on lookup). Designed for the
 * render/compute command-stream hot path.
 */

typedef struct {
  uint64_t handle;
  uint32_t client_id;
  uint32_t flags;
  void *obj;
  uint64_t aux0;
  uint64_t aux1;
} kmtl_handle_entry_t;

typedef void (*kmtl_handle_release_fn)(kmtl_handle_entry_t *entry);

typedef struct {
  kmtl_handle_entry_t *slots;
  uint32_t cap;
  uint32_t mask;
  uint32_t shift;
  uint32_t count;
  kmtl_handle_release_fn release_fn;
} kmtl_handle_table_t;

static inline uint32_t kmtl_ht_hash(uint64_t handle, uint32_t shift) {
  return (uint32_t)((handle * 11400714819323198485ULL) >> shift);
}

static inline uint32_t kmtl_ht_shift_for_cap(uint32_t cap) {
  uint32_t bits = 0;
  uint32_t c = cap;
  while (c > 1u) {
    c >>= 1;
    bits++;
  }
  return 64u - bits;
}

static inline bool kmtl_ht_init(kmtl_handle_table_t *t, uint32_t initial_cap, kmtl_handle_release_fn release_fn) {
  memset(t, 0, sizeof(*t));
  uint32_t cap = 64u;
  while (cap < initial_cap && cap < (1u << 24)) cap <<= 1;
  t->slots = (kmtl_handle_entry_t *)calloc(cap, sizeof(kmtl_handle_entry_t));
  if (!t->slots) return false;
  t->cap = cap;
  t->mask = cap - 1u;
  t->shift = kmtl_ht_shift_for_cap(cap);
  t->count = 0;
  t->release_fn = release_fn;
  return true;
}

static inline void kmtl_ht_clear(kmtl_handle_table_t *t) {
  if (!t || !t->slots) return;
  if (t->release_fn) {
    for (uint32_t i = 0; i < t->cap; i++) {
      if (t->slots[i].handle != 0) {
        t->release_fn(&t->slots[i]);
      }
    }
  }
  memset(t->slots, 0, (size_t)t->cap * sizeof(kmtl_handle_entry_t));
  t->count = 0;
}

static inline void kmtl_ht_destroy(kmtl_handle_table_t *t) {
  if (!t) return;
  kmtl_ht_clear(t);
  free(t->slots);
  t->slots = NULL;
  t->cap = 0;
  t->mask = 0;
  t->shift = 0;
  t->count = 0;
}

static inline bool kmtl_ht_grow(kmtl_handle_table_t *t) {
  if (t->cap >= (1u << 24)) return false;
  uint32_t new_cap = t->cap << 1;
  uint32_t new_mask = new_cap - 1u;
  uint32_t new_shift = kmtl_ht_shift_for_cap(new_cap);
  kmtl_handle_entry_t *ns = (kmtl_handle_entry_t *)calloc(new_cap, sizeof(kmtl_handle_entry_t));
  if (!ns) return false;
  for (uint32_t i = 0; i < t->cap; i++) {
    if (t->slots[i].handle != 0) {
      uint32_t idx = kmtl_ht_hash(t->slots[i].handle, new_shift);
      while (ns[idx].handle != 0) idx = (idx + 1u) & new_mask;
      ns[idx] = t->slots[i];
    }
  }
  free(t->slots);
  t->slots = ns;
  t->cap = new_cap;
  t->mask = new_mask;
  t->shift = new_shift;
  return true;
}

static inline kmtl_handle_entry_t *kmtl_ht_find(const kmtl_handle_table_t *t, uint64_t handle) {
  if (__builtin_expect(!t || !t->slots || handle == 0, 0)) return NULL;
  uint32_t idx = kmtl_ht_hash(handle, t->shift);
  for (;;) {
    kmtl_handle_entry_t *e = &t->slots[idx];
    if (e->handle == handle) return e;
    if (e->handle == 0) return NULL;
    idx = (idx + 1u) & t->mask;
  }
}

static inline bool kmtl_ht_insert(kmtl_handle_table_t *t, kmtl_handle_entry_t entry) {
  if (!t || !t->slots || entry.handle == 0) return false;
  if ((uint64_t)(t->count + 1u) * 10ULL >= (uint64_t)t->cap * 7ULL) {
    if (!kmtl_ht_grow(t)) return false;
  }
  uint32_t idx = kmtl_ht_hash(entry.handle, t->shift);
  for (;;) {
    if (t->slots[idx].handle == 0) {
      t->slots[idx] = entry;
      t->count++;
      return true;
    }
    if (t->slots[idx].handle == entry.handle) {
      if (t->release_fn) t->release_fn(&t->slots[idx]);
      t->slots[idx] = entry;
      return true;
    }
    idx = (idx + 1u) & t->mask;
  }
}

static inline void kmtl_ht_erase_at(kmtl_handle_table_t *t, uint32_t idx) {
  if (t->release_fn) t->release_fn(&t->slots[idx]);
  t->count--;
  uint32_t cur = idx;
  for (;;) {
    uint32_t next = (cur + 1u) & t->mask;
    if (t->slots[next].handle == 0) {
      memset(&t->slots[cur], 0, sizeof(kmtl_handle_entry_t));
      return;
    }
    uint32_t ideal = kmtl_ht_hash(t->slots[next].handle, t->shift);
    uint32_t dist_next = (next - ideal) & t->mask;
    uint32_t dist_cur = (cur - ideal) & t->mask;
    if (dist_cur < dist_next) {
      t->slots[cur] = t->slots[next];
      cur = next;
    } else {
      /* Advance only past entries that cannot move back; keep scanning until empty slot. */
      uint32_t scan = (next + 1u) & t->mask;
      bool moved = false;
      while (t->slots[scan].handle != 0) {
        uint32_t s_ideal = kmtl_ht_hash(t->slots[scan].handle, t->shift);
        uint32_t d_scan = (scan - s_ideal) & t->mask;
        uint32_t d_cur = (cur - s_ideal) & t->mask;
        if (d_cur < d_scan) {
          t->slots[cur] = t->slots[scan];
          cur = scan;
          moved = true;
          break;
        }
        scan = (scan + 1u) & t->mask;
      }
      if (!moved) {
        memset(&t->slots[cur], 0, sizeof(kmtl_handle_entry_t));
        return;
      }
    }
  }
}

static inline bool kmtl_ht_remove(kmtl_handle_table_t *t, uint64_t handle, uint32_t client_id) {
  if (!t || !t->slots || handle == 0) return false;
  uint32_t idx = kmtl_ht_hash(handle, t->shift);
  for (;;) {
    uint64_t h = t->slots[idx].handle;
    if (h == 0) return false;
    if (h == handle) {
      if (client_id != 0 && t->slots[idx].client_id != client_id) return false;
      kmtl_ht_erase_at(t, idx);
      return true;
    }
    idx = (idx + 1u) & t->mask;
  }
}

static inline uint32_t kmtl_ht_count_client(const kmtl_handle_table_t *t, uint32_t client_id) {
  if (!t || !t->slots) return 0;
  uint32_t n = 0;
  for (uint32_t i = 0; i < t->cap; i++) {
    if (t->slots[i].handle != 0 && t->slots[i].client_id == client_id) n++;
  }
  return n;
}

static inline uint32_t kmtl_ht_remove_client(kmtl_handle_table_t *t, uint32_t client_id) {
  if (!t || !t->slots) return 0;
  uint32_t removed = 0;
  uint32_t i = 0;
  while (i < t->cap) {
    if (t->slots[i].handle != 0 && t->slots[i].client_id == client_id) {
      kmtl_ht_erase_at(t, i);
      removed++;
      /* Re-check slot i because backward-shift may have moved another matching entry into i. */
    } else {
      i++;
    }
  }
  return removed;
}

#ifdef __cplusplus
}
#endif
