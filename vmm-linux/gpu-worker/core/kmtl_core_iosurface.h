/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Cross-client zero-copy IOSurface token registry for KMTL GPU workers.
 * Maps opaque 128-bit CSPRNG tokens to refcounted image backings and tracks
 * per-client texture handle holders so exporting and importing clients share
 * one underlying GPU image with zero blit and zero CPU copy.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kmtl_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*kido_vk_iosurf_drop_fn)(void *backing, void *ctx);

typedef struct {
  uint64_t handle;
  uint32_t client_id;
} kido_vk_iosurf_holder_t;

typedef struct {
  uint32_t width;
  uint32_t height;
  uint32_t depth;
  uint32_t mip_levels;
  uint32_t sample_count;
  uint32_t array_length;
  uint32_t pixel_format;
  uint32_t bytes_per_row;
  uint32_t texture_type;
  uint32_t storage_mode;
  uint32_t usage;
  uint32_t flags;
  uint32_t sw_bc_mtl_fmt;
  uint32_t base_level;
  uint32_t level_count;
  uint32_t base_slice;
  uint32_t slice_count;
  uint8_t swizzle[4];
  bool has_swizzle;
  bool can_linear_blit;
} kido_vk_iosurf_meta_t;

typedef struct {
  uint8_t token[KMTL_IOSURFACE_TOKEN_LEN];
  void *backing;
  kido_vk_iosurf_meta_t meta;
  kido_vk_iosurf_holder_t *holders;
  size_t holder_count;
  size_t holder_cap;
} kido_vk_iosurf_entry_t;

typedef struct {
  kido_vk_iosurf_entry_t *entries;
  size_t count;
  size_t cap;
  uint32_t max_global;
  uint32_t max_per_client;
  bool initialized;
} kido_vk_iosurf_table_t;

bool kido_vk_iosurf_table_init(kido_vk_iosurf_table_t *tbl,
                               uint32_t max_global,
                               uint32_t max_per_client);

void kido_vk_iosurf_table_clear(kido_vk_iosurf_table_t *tbl,
                                kido_vk_iosurf_drop_fn drop_fn,
                                void *ctx);

void kido_vk_iosurf_table_destroy(kido_vk_iosurf_table_t *tbl,
                                  kido_vk_iosurf_drop_fn drop_fn,
                                  void *ctx);

uint32_t kido_vk_iosurf_compute_bpr(uint32_t width,
                                    uint32_t block_w,
                                    uint32_t block_bytes,
                                    uint32_t bpr_hint);

size_t kido_vk_iosurf_count_client(const kido_vk_iosurf_table_t *tbl, uint32_t client_id);

void kido_vk_iosurf_fill_info(const kido_vk_iosurf_entry_t *entry,
                              struct kmtl_iosurface_info *out_info);

/*
 * Attenuate IOSurface usage rights on import.
 * usage_override == 0 inherits grant_usage; nonzero must be a subset of
 * grant_usage (never widens via bitwise OR). Returns false if widening attempted.
 */
bool kido_vk_iosurf_attenuate_usage(uint32_t grant_usage,
                                    uint32_t usage_override,
                                    uint32_t *out_effective);

/*
 * Export (handle, client_id, backing) under a 128-bit CSPRNG token.
 * Reuses an existing grant entry ONLY when handle is already a holder OR
 * (backing, view_range, pixel_format, usage) match identically.
 * Sets *out_took_ref = true only when a new entry took ownership of a backing
 * reference (caller must increment backing->ref_count).
 */
int32_t kido_vk_iosurf_export(kido_vk_iosurf_table_t *tbl,
                              uint64_t handle,
                              uint32_t client_id,
                              void *backing,
                              const kido_vk_iosurf_meta_t *meta,
                              kido_vk_iosurf_entry_t **out_entry,
                              bool *out_took_ref);

/* Constant-time lookup by 128-bit token; rejects all-zero or unknown tokens. */
kido_vk_iosurf_entry_t *kido_vk_iosurf_lookup_token(kido_vk_iosurf_table_t *tbl,
                                                    const uint8_t token[KMTL_IOSURFACE_TOKEN_LEN]);

/* Attach a newly imported texture handle to an existing registry entry. */
int32_t kido_vk_iosurf_attach_holder(kido_vk_iosurf_table_t *tbl,
                                     kido_vk_iosurf_entry_t *entry,
                                     uint64_t new_handle,
                                     uint32_t client_id);

/*
 * Restore a checkpointed IOSurface entry with an exact 128-bit token and holder list.
 * Rejects all-zero or duplicate tokens, empty holder lists, and quota violations.
 * Sets *out_took_ref = true when the table took ownership of a backing reference.
 */
int32_t kido_vk_iosurf_restore_entry(kido_vk_iosurf_table_t *tbl,
                                     const uint8_t token[KMTL_IOSURFACE_TOKEN_LEN],
                                     void *backing,
                                     const kido_vk_iosurf_meta_t *meta,
                                     const kido_vk_iosurf_holder_t *holders,
                                     size_t holder_count,
                                     bool *out_took_ref);

/*
 * Release one texture handle from the registry. When the last holder of an
 * entry is removed, removes the entry and invokes drop_fn(backing, ctx).
 */
void kido_vk_iosurf_release_handle(kido_vk_iosurf_table_t *tbl,
                                   uint64_t handle,
                                   kido_vk_iosurf_drop_fn drop_fn,
                                   void *ctx);

/* Release every holder belonging to client_id, dropping zero-holder entries. */
void kido_vk_iosurf_release_client(kido_vk_iosurf_table_t *tbl,
                                   uint32_t client_id,
                                   kido_vk_iosurf_drop_fn drop_fn,
                                   void *ctx);

#ifdef __cplusplus
}
#endif
