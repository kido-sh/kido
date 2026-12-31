/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Internal shared types between KMST v1 transactional preflight and restore.
 */
#ifndef KIDO_KMTL_CORE_WORKER_KMST_INTERNAL_H
#define KIDO_KMTL_CORE_WORKER_KMST_INTERNAL_H

#include "kmtl_core_worker.h"

#include <stdio.h>
#include <string.h>

#define KMST_CORE_MAX_TABLE_ENTRIES 65536u

typedef struct {
  uint8_t sha[KMST_SHA256_LEN];
  uint32_t kind;
  const uint8_t *data;
  size_t len;
  kmtl_core_lib_blob_t *blob;
  bool preflight_counted;
} rst_lib_blob_t;

typedef struct {
  uint8_t sha[KMST_SHA256_LEN];
  uint8_t lib_sha[KMST_SHA256_LEN];
  char name[KMTL_CORE_MAX_FN_NAME + 1u];
  const uint8_t *payload;
  size_t payload_len;
} rst_fn_spec_t;

static inline void kmst_rst_set_err(char *buf, size_t cap, const char *msg) {
  if (buf && cap > 0u && buf[0] == '\0') snprintf(buf, cap, "%s", msg);
}

static inline bool kmst_rst_sha_is_zero(const uint8_t sha[KMST_SHA256_LEN]) {
  for (size_t i = 0u; i < KMST_SHA256_LEN; i++) {
    if (sha[i] != 0u) return false;
  }
  return true;
}

static inline rst_lib_blob_t *kmst_rst_find_lib(rst_lib_blob_t *arr,
                                                size_t n,
                                                const uint8_t sha[KMST_SHA256_LEN]) {
  for (size_t i = 0u; i < n; i++) {
    if (memcmp(arr[i].sha, sha, KMST_SHA256_LEN) == 0) return &arr[i];
  }
  return NULL;
}

static inline const rst_fn_spec_t *kmst_rst_find_fn(const rst_fn_spec_t *arr,
                                                    size_t n,
                                                    const uint8_t sha[KMST_SHA256_LEN]) {
  for (size_t i = 0u; i < n; i++) {
    if (memcmp(arr[i].sha, sha, KMST_SHA256_LEN) == 0) return &arr[i];
  }
  return NULL;
}

typedef struct {
  uint8_t token[KMTL_IOSURFACE_TOKEN_LEN];
  uint32_t usage;
  uint32_t pixel_format;
  uint32_t texture_type;
  uint32_t width;
  uint32_t height;
  uint32_t depth;
  uint32_t mip_levels;
  uint32_t array_length;
  uint32_t base_level;
  uint32_t level_count;
  uint32_t base_slice;
  uint32_t slice_count;
} rst_iosurf_grant_t;

static inline const rst_iosurf_grant_t *kmst_rst_find_igrant(
    const rst_iosurf_grant_t *arr,
    size_t n,
    const uint8_t tok[KMTL_IOSURFACE_TOKEN_LEN]) {
  for (size_t i = 0u; i < n; i++) {
    if (memcmp(arr[i].token, tok, KMTL_IOSURFACE_TOKEN_LEN) == 0) return &arr[i];
  }
  return NULL;
}

bool kmtl_core_kmst_preflight_all(const kmtl_core_worker_t *w,
                                  uint32_t target_slot,
                                  bool filter_slot,
                                  const kmst_sec_view_t *secs,
                                  uint32_t nsecs,
                                  kmst_buf_shm_meta_t **out_bmetas,
                                  size_t *out_bmeta_cnt,
                                  kmst_buf_va_meta_t **out_vmetas,
                                  size_t *out_vmeta_cnt,
                                  uint64_t *out_va_next,
                                  uint64_t *out_slot_next_handle,
                                  rst_lib_blob_t **out_lblobs,
                                  size_t *out_lblob_cnt,
                                  rst_fn_spec_t **out_fspecs,
                                  size_t *out_fspec_cnt,
                                  rst_iosurf_grant_t **out_igrants,
                                  size_t *out_igrant_cnt,
                                  char *err_buf,
                                  size_t err_cap);

#endif /* KIDO_KMTL_CORE_WORKER_KMST_INTERNAL_H */
