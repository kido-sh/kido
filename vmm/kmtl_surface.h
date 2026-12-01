/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kmtl_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KMTL_DISPLAY_MIN_DIM 64u
#define KMTL_SURFACE_MAX_DIM 16384u
#define KMTL_DISPLAY_MAX_DIM KMTL_SURFACE_MAX_DIM
#define KMTL_DISP_DEF_W 1280u
#define KMTL_DISP_DEF_H 720u
#define KMTL_SURFACE_DEFAULT_DRAWABLES 3u

enum {
  KMTL_SWAP_SLOT_FREE = 0,
  KMTL_SWAP_SLOT_ACQUIRED = 1,
  KMTL_SWAP_SLOT_PRESENTING = 2,
};

typedef struct {
  uint64_t tex_handle;
  uint64_t drawable_id;
  uint32_t state;
  uint32_t generation;
} kmtl_swap_slot_t;

typedef struct {
  uint64_t handle;
  uint32_t client_id;
  uint32_t width;
  uint32_t height;
  uint32_t pixel_format;
  uint32_t drawable_count;
  bool framebuffer_only;
  bool display_sync;
  uint32_t generation;
  uint64_t next_drawable_id;
  uint32_t cursor;
  kmtl_swap_slot_t slots[KMTL_MAX_SWAPCHAIN_DRAWABLES];
  void *user_data;
} kmtl_surface_t;

typedef void (*kmtl_surface_release_fn)(kmtl_surface_t *surface);

typedef struct {
  kmtl_surface_t *items;
  uint32_t count;
  uint32_t cap;
  uint32_t max_per_client; /* 0 = unlimited OSS default */
  kmtl_surface_release_fn release_fn;
} kmtl_surface_table_t;

bool kmtl_surface_valid_pixel_format(uint32_t pixel_format);
uint32_t kmtl_surface_clamp_drawable_count(uint32_t requested);
bool kmtl_display_parse_size(const char *s, uint32_t *w_out, uint32_t *h_out);

bool kmtl_surface_table_init(kmtl_surface_table_t *t, kmtl_surface_release_fn release_fn);
void kmtl_surface_table_set_quota(kmtl_surface_table_t *t, uint32_t max_per_client);
void kmtl_surface_table_clear(kmtl_surface_table_t *t);
void kmtl_surface_table_destroy(kmtl_surface_table_t *t);

uint32_t kmtl_surface_count_client(const kmtl_surface_table_t *t, uint32_t client_id);
kmtl_surface_t *kmtl_surface_find(kmtl_surface_table_t *t, uint64_t handle, uint32_t client_id);

kmtl_surface_t *kmtl_surface_create(kmtl_surface_table_t *t,
                                    uint64_t handle,
                                    uint32_t client_id,
                                    uint32_t width,
                                    uint32_t height,
                                    uint32_t pixel_format,
                                    uint32_t drawable_count,
                                    bool framebuffer_only,
                                    bool display_sync,
                                    const uint64_t *tex_handles);

kmtl_surface_t *kmtl_surface_restore(kmtl_surface_table_t *t, const kmtl_surface_t *src);

bool kmtl_surface_reconfigure(kmtl_surface_t *s,
                              uint32_t width,
                              uint32_t height,
                              uint32_t pixel_format,
                              uint32_t drawable_count,
                              bool framebuffer_only,
                              bool display_sync,
                              const uint64_t *new_tex_handles,
                              uint64_t *old_tex_handles_out,
                              uint32_t *old_count_out);

bool kmtl_surface_acquire(kmtl_surface_t *s,
                          uint32_t *slot_idx_out,
                          uint64_t *drawable_id_out,
                          uint64_t *tex_handle_out);

bool kmtl_surface_has_presenting(const kmtl_surface_t *s);

bool kmtl_surface_validate_present(const kmtl_surface_t *s,
                                   uint64_t drawable_id,
                                   uint32_t *slot_idx_out,
                                   uint64_t *tex_handle_out);

bool kmtl_surface_begin_present(kmtl_surface_t *s,
                                uint64_t drawable_id,
                                uint32_t *slot_idx_out,
                                uint64_t *tex_handle_out,
                                uint32_t *slot_gen_out);

bool kmtl_surface_discard(kmtl_surface_t *s, uint64_t drawable_id);

bool kmtl_surface_finish_present(kmtl_surface_t *s, uint32_t slot_idx, uint32_t slot_gen);

bool kmtl_surface_destroy(kmtl_surface_table_t *t,
                          uint64_t handle,
                          uint32_t client_id,
                          uint64_t *old_tex_handles_out,
                          uint32_t *old_count_out);

void kmtl_surface_close_client(kmtl_surface_table_t *t,
                               uint32_t client_id,
                               void (*drop_tex_cb)(uint64_t tex_handle, void *ctx),
                               void *ctx);

#ifdef __cplusplus
}
#endif
