/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Backend-agnostic core state primitives: handle allocator, client/quota
 * accounting, completion-page atomic writes, texture sizing, and single-pass
 * KMTL command-stream validation + hazard-set extraction.
 */
#ifndef KIDO_KMTL_CORE_STATE_H
#define KIDO_KMTL_CORE_STATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kmtl_gpu_backend.h"
#include "kmtl_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KMTL_CORE_PTR_TAG_BYTES              0x80000000u
#define KMTL_CORE_MAX_LIB_SOURCE_BYTES       (4u * 1024u * 1024u)
#define KMTL_CORE_MAX_TOTAL_LIB_SOURCE_BYTES (32u * 1024u * 1024u)
#define KMTL_CORE_MAX_TOTAL_LIB_BINARY_BYTES (512u * 1024u * 1024u)
#define KMTL_CORE_MAX_TOTAL_FN_BYTES         (256u * 1024u * 1024u)
#define KMTL_CORE_MAX_CB_HAZARDS             4096u

typedef bool (*kmtl_handle_in_use_fn)(void *ctx, uint64_t handle);

typedef struct {
  uint64_t next_handle;
  uint64_t next_buf_handle;
  bool wrapped;
} kmtl_handle_alloc_t;

void kmtl_handle_alloc_init(kmtl_handle_alloc_t *a);
bool kmtl_handle_alloc_next(kmtl_handle_alloc_t *a,
                            bool require_buf_tag_safe,
                            kmtl_handle_in_use_fn in_use_fn,
                            void *ctx,
                            uint64_t *out_handle);

typedef struct {
  uint32_t max_inflight_cmds;
  uint32_t max_clients;
  uint32_t max_buffers_per_client;
  uint32_t max_libs_per_client;
  uint32_t max_fns_per_client;
  uint32_t max_psos_per_client;
  uint32_t max_queues_per_client;
  uint32_t max_textures_per_client;
  uint32_t max_samplers_per_client;
  uint32_t max_ds_per_client;
  uint32_t max_rpsos_per_client;
  uint32_t max_rpc_bytes;
  uint64_t max_shm_bytes;
  uint64_t max_vram_bytes;
  uint64_t max_lib_source_bytes;
  uint64_t max_total_lib_source_bytes;
  uint64_t max_total_lib_binary_bytes;
  uint64_t max_total_fn_bytes;
  uint64_t drain_timeout_ms;
  uint64_t fence_timeout_ms;
  uint64_t compile_timeout_ms;
} kmtl_worker_quotas_t;

void kmtl_worker_quotas_init_defaults(kmtl_worker_quotas_t *q);

/* Lockless completion-page slot writer matching Metal/VK guest acquire-load contract. */
void kmtl_comp_slot_write(void *comp_slot_ptr,
                          uint64_t completed_seq,
                          uint64_t scheduled_seq,
                          int32_t last_error,
                          uint32_t generation,
                          uint64_t start_ns,
                          uint64_t end_ns,
                          uint64_t error_seq);

/* Hazard-set container helpers. */
void kmtl_hazard_set_init(kmtl_gpu_hazard_set_t *hs);
void kmtl_hazard_set_free(kmtl_gpu_hazard_set_t *hs);
bool kmtl_hazard_set_add(kmtl_gpu_hazard_set_t *hs,
                         uint64_t resource_handle,
                         bool is_texture,
                         uint64_t offset,
                         uint64_t length,
                         uint32_t stage_mask,
                         bool is_write);

/* Explicit residency-set container helpers (strictly separated from hazards). */
void kmtl_residency_set_init(kmtl_gpu_residency_set_t *rs);
void kmtl_residency_set_free(kmtl_gpu_residency_set_t *rs);
bool kmtl_residency_set_add(kmtl_gpu_residency_set_t *rs,
                            uint64_t handle,
                            uint32_t kind,
                            uint32_t usage,
                            uint32_t stages,
                            uint32_t enc_idx);

/* Extended texture metadata for render-pass and IOSurface grant validation. */
typedef struct {
  struct kmtl_texture_desc desc;
  uint64_t backing_id;
  uint32_t backing_mips;
  uint32_t backing_layers;
  uint32_t backing_depth;
  uint32_t abs_base_level;
  uint32_t abs_base_slice;
  uint32_t grant_usage_mask;
  bool is_iosurf_import;
  bool is_sw_bc;
} kmtl_cmd_tex_info_t;

/* Lookup callbacks used by the single-pass command stream validator. */
typedef struct {
  void *ctx;
  uint32_t client_id;
  bool (*buf_lookup)(void *ctx, uint32_t client_id, uint64_t handle, uint64_t *out_len);
  bool (*tex_lookup)(void *ctx, uint32_t client_id, uint64_t handle);
  bool (*tex_desc_lookup)(void *ctx,
                          uint32_t client_id,
                          uint64_t handle,
                          struct kmtl_texture_desc *out_desc);
  bool (*pso_lookup)(void *ctx, uint32_t client_id, uint64_t handle, bool is_render);
  bool (*sampler_lookup)(void *ctx, uint32_t client_id, uint64_t handle);
  bool (*ds_lookup)(void *ctx, uint32_t client_id, uint64_t handle);
  bool (*accel_lookup)(void *ctx, uint32_t client_id, uint64_t handle);
  bool (*surface_lookup)(void *ctx, uint32_t client_id, uint64_t surface_handle, uint64_t drawable_id);
  bool (*tex_info_lookup)(void *ctx,
                          uint32_t client_id,
                          uint64_t handle,
                          kmtl_cmd_tex_info_t *out_info);
} kmtl_cmd_lookup_t;

/*
 * Validate an entire KMTL command stream ONCE in worker memory and extract its
 * resource hazard set (and optional per-encoder USE_RESOURCE residency set)
 * before invoking ops->submit_cb.
 * Returns KMTL_OK on success or a negative KMTL_ERR_* status code.
 */
int32_t kmtl_cmd_validate_and_extract_ex(const uint8_t *cmd_bytes,
                                         size_t cmd_len,
                                         const kmtl_cmd_lookup_t *lookup,
                                         kmtl_gpu_hazard_set_t *out_hazards,
                                         kmtl_gpu_residency_set_t *out_residencies);

int32_t kmtl_cmd_validate_and_extract(const uint8_t *cmd_bytes,
                                      size_t cmd_len,
                                      const kmtl_cmd_lookup_t *lookup,
                                      kmtl_gpu_hazard_set_t *out_hazards);

typedef struct {
  uint32_t aspect_count;
  uint32_t aspect_codes[2]; /* 0=color, 1=depth, 2=stencil (KMST v1 wire codes) */
  uint32_t aspect_bpp[2];
  uint32_t block_w;
  uint32_t block_h;
  bool is_depth;
  bool is_stencil;
  bool is_compressed;
  bool is_a8;
  bool is_ycbcr_2p;
} kmtl_tex_aspect_info_t;

/* Pixel format bytes-per-pixel (uncompressed formats; returns 0 if unknown/compressed). */
uint32_t kmtl_pixfmt_bytes_per_pixel(uint32_t mtl_pixel_format);

/* Enumerate KMST v1 aspects (color / depth / stencil) and per-aspect bpp. */
bool kmtl_pixfmt_aspect_info(uint32_t mtl_pixel_format, kmtl_tex_aspect_info_t *out);

/* Resolve transfer aspect (0=color, 1=depth, 2=stencil) from pixel format and region flags. */
uint32_t kmtl_texture_resolve_xfer_aspect(uint32_t mtl_pixel_format,
                                          uint32_t region_flags,
                                          uint32_t *out_bpp);

/* Compute total effective slices (accounts for Cube/CubeArray x6 and 3D=1). */
uint32_t kmtl_texture_slice_count(const struct kmtl_texture_desc *desc);

/* Compute total linear byte size of a texture descriptor with overflow checks. */
bool kmtl_texture_compute_total_bytes(const struct kmtl_texture_desc *desc,
                                      uint32_t *out_bpp,
                                      uint64_t *out_total_bytes);

/* Validate a texture view descriptor against its parent descriptor (in-place normalizes dims). */
bool kmtl_texture_validate_view_desc(const struct kmtl_texture_desc *parent_desc,
                                     struct kmtl_texture_desc *view_desc);

/* Validate BEGIN_RENDER_PASS attachment coords, formats, sample counts, and IOSurface grants. */
int32_t kmtl_validate_render_pass_cmd(const struct kmtl_cmd_begin_render_pass *rp,
                                      const struct kmtl_rp_color_attach *colors,
                                      const kmtl_cmd_lookup_t *lookup);

/* Validate texture transfer region bounds and host stride/buffer length with checked arithmetic. */
bool kmtl_texture_validate_xfer_layout(const struct kmtl_texture_desc *desc,
                                       uint32_t aspect_bpp,
                                       uint32_t slice,
                                       uint32_t level,
                                       uint32_t ox,
                                       uint32_t oy,
                                       uint32_t oz,
                                       uint32_t w,
                                       uint32_t h,
                                       uint32_t d,
                                       uint64_t bpr_in,
                                       uint64_t bpi_in,
                                       uint64_t host_len,
                                       uint64_t *out_bpr,
                                       uint64_t *out_bpi,
                                       uint64_t *out_need_host);

#ifdef __cplusplus
}
#endif

#endif /* KIDO_KMTL_CORE_STATE_H */
