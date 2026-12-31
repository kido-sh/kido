/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Vulkan-free journal for deferred TLAS->BLAS reference drops and unsubmitted
 * command-buffer rollback. When a TLAS is rebuilt or overwritten during command
 * buffer recording, its previous BLAS references remain pinned until GPU fence
 * retirement so earlier dispatches in the same command buffer cannot observe
 * premature BLAS destruction, and failed unsubmitted command buffers unwind
 * TLAS->BLAS ownership in LIFO order.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

typedef struct {
  size_t tlas_idx;
  size_t *old_blas_idx;
  uint32_t old_blas_cnt;
} kido_vk_tlas_blas_undo_t;

typedef struct {
  kido_vk_tlas_blas_undo_t *items;
  size_t len;
  size_t cap;
} kido_vk_tlas_ref_journal_t;

typedef void (*kido_vk_tlas_drop_blas_fn)(size_t blas_idx, void *ctx);
typedef void (*kido_vk_tlas_swap_fn)(size_t tlas_idx,
                                     size_t *restore_blas_idx,
                                     uint32_t restore_blas_cnt,
                                     void *ctx);

static inline bool kido_vk_tlas_journal_push(kido_vk_tlas_ref_journal_t *j,
                                             size_t tlas_idx,
                                             size_t *old_blas_idx,
                                             uint32_t old_blas_cnt) {
  if (!j) return false;
  if (j->len == j->cap) {
    if (j->cap > SIZE_MAX / 2u) return false;
    size_t ncap = j->cap ? j->cap * 2u : 8u;
    if (ncap > SIZE_MAX / sizeof(*j->items)) return false;
    kido_vk_tlas_blas_undo_t *ni =
        (kido_vk_tlas_blas_undo_t *)realloc(j->items, ncap * sizeof(*ni));
    if (!ni) return false;
    j->items = ni;
    j->cap = ncap;
  }
  j->items[j->len++] = (kido_vk_tlas_blas_undo_t){
      .tlas_idx = tlas_idx,
      .old_blas_idx = old_blas_idx,
      .old_blas_cnt = old_blas_cnt,
  };
  return true;
}

static inline void kido_vk_tlas_journal_commit_retire(kido_vk_tlas_ref_journal_t *j,
                                                      kido_vk_tlas_drop_blas_fn drop_fn,
                                                      void *ctx) {
  if (!j) return;
  for (size_t i = 0u; i < j->len; i++) {
    size_t *refs = j->items[i].old_blas_idx;
    uint32_t cnt = j->items[i].old_blas_cnt;
    j->items[i].old_blas_idx = NULL;
    j->items[i].old_blas_cnt = 0u;
    if (drop_fn && refs) {
      for (uint32_t k = 0u; k < cnt; k++) {
        drop_fn(refs[k], ctx);
      }
    }
    free(refs);
  }
  j->len = 0u;
}

static inline void kido_vk_tlas_journal_rollback(kido_vk_tlas_ref_journal_t *j,
                                                 kido_vk_tlas_swap_fn swap_fn,
                                                 void *ctx) {
  if (!j) return;
  while (j->len > 0u) {
    kido_vk_tlas_blas_undo_t u = j->items[--j->len];
    if (swap_fn) {
      swap_fn(u.tlas_idx, u.old_blas_idx, u.old_blas_cnt, ctx);
    } else {
      free(u.old_blas_idx);
    }
  }
}

static inline void kido_vk_tlas_journal_destroy(kido_vk_tlas_ref_journal_t *j) {
  if (!j) return;
  kido_vk_tlas_journal_commit_retire(j, NULL, NULL);
  free(j->items);
  j->items = NULL;
  j->cap = 0u;
}
