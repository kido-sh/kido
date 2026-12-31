/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Vulkan/DRM/Mesa-free pluggable GPU backend ABI for KMTL workers.
 *
 * Every backend (null conformance, Vulkan, or direct DRM)
 * implements kmtl_gpu_backend_ops_t with explicit struct_size and
 * abi_version validation. Command validation, client quotas, handle
 * allocation, hazard extraction, KMST checkpoint orchestration, and
 * capture/replay live in libkmtl_worker_core.a.
 */
#ifndef KIDO_KMTL_GPU_BACKEND_H
#define KIDO_KMTL_GPU_BACKEND_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kmtl_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KMTL_GPU_BACKEND_ABI_VERSION 1u

/* Shader / pipeline artifact format capability bitmask. */
#define KMTL_ARTIFACT_SPIRV     (1u << 0)
#define KMTL_ARTIFACT_AIRN      (1u << 1)
#define KMTL_ARTIFACT_MSL       (1u << 2)
#define KMTL_ARTIFACT_NULL      (1u << 3)
#define KMTL_ARTIFACT_SPIRV_BDA (1u << 4)

/* Generic GPU stage bitmask for backend-agnostic hazard sets. */
#define KMTL_STAGE_COMPUTE  (1u << 0)
#define KMTL_STAGE_BLIT     (1u << 1)
#define KMTL_STAGE_VERTEX   (1u << 2)
#define KMTL_STAGE_FRAGMENT (1u << 3)
#define KMTL_STAGE_HOST     (1u << 4)

typedef enum {
  KMTL_SYNC_HOST_TO_GPU = 0,
  KMTL_SYNC_GPU_TO_HOST = 1,
} kmtl_gpu_sync_dir_t;

typedef struct {
  char device_name[128];
  uint64_t registry_id;
  uint64_t max_buffer_length;
  uint64_t recommended_max_working_set_size;
  uint64_t gpu_family_mask;
  uint32_t max_threads_per_threadgroup[3];
  uint32_t max_threadgroup_memory_length;
  uint32_t host_page_size;
  uint32_t feature_flags;
  uint32_t dmabuf_tail_guard_bytes;
  uint32_t artifact_format_mask;
  uint32_t vendor_kind;
} kmtl_gpu_probe_info_t;

typedef struct {
  uint8_t *shm_base;
  uint64_t shm_size;
  int shm_fd;
  uint32_t host_page_size;
  uint64_t max_vram_bytes;
  uint32_t max_inflight_cmds;
  uint64_t drain_timeout_ms;
  uint64_t fence_timeout_ms;
  uint64_t compile_timeout_ms;
  const char *subspec;
  const char *cache_dir;
  const char *air_cache_dir;
  const char *air_cache_mode;
  uint32_t open_flags;
  /* Optional display channel / KMS configuration (zero-initialized when unused). */
  int display_frame_fd;
  int display_notify_fd;
  uint32_t display_width;
  uint32_t display_height;
  bool headless_display;
  const char *kms_display_spec;
} kmtl_gpu_open_cfg_t;

typedef struct {
  uint64_t handle;
  uint32_t client_id;
  uint64_t requested_len;
  uint64_t aligned_len;
  uint64_t resource_options;
  uint64_t shm_offset;
  uint64_t shm_len;
  bool is_private;
  bool is_guest_dmabuf;
  int dmabuf_fd;
  uint32_t guest_page_offset;
  uint64_t guest_va;
  uint64_t dmabuf_total_bytes;
  uint64_t dmabuf_guard_bytes;
} kmtl_gpu_buf_desc_t;

typedef struct {
  uint64_t handle;
  uint32_t client_id;
  struct kmtl_texture_desc desc;
  uint32_t flags;
  bool is_alias;
  bool is_iosurf_import;
  uint64_t parent_handle;
  uint32_t grant_usage_mask;
  void *parent_backend_tex;
} kmtl_gpu_tex_desc_t;

typedef struct {
  kmtl_gpu_sync_dir_t dir;
  uint32_t aspect; /* 0=color, 1=depth, 2=stencil */
  uint32_t slice;
  uint32_t level;
  uint32_t origin_x;
  uint32_t origin_y;
  uint32_t origin_z;
  uint32_t width;
  uint32_t height;
  uint32_t depth;
  uint64_t bytes_per_row;
  uint64_t bytes_per_image;
  void *host_ptr;
  size_t host_len;
} kmtl_gpu_tex_xfer_t;

typedef struct {
  uint64_t handle;
  uint32_t client_id;
  bool is_render;
  uint32_t artifact_format;
  const void *artifact_ptr;
  size_t artifact_len;
  const char *entry_name;
  uint32_t binding_mask;
  uint32_t readonly_mask;
  uint32_t max_tg;
  uint64_t pso_flags;
  const void *render_desc_ptr;
  size_t render_desc_len;
  const void *lib_ptr;
  size_t lib_len;
  uint32_t lib_kind; /* 1=source, 2=data (metallib/precompiled) */
} kmtl_gpu_pso_desc_t;

typedef struct {
  uint64_t resource_handle;
  uint64_t offset;
  uint64_t length;
  uint32_t stage_mask;
  uint8_t is_texture;
  uint8_t is_write;
  uint8_t reserved[2];
} kmtl_gpu_hazard_entry_t;

typedef struct {
  kmtl_gpu_hazard_entry_t *entries;
  size_t count;
  size_t cap;
} kmtl_gpu_hazard_set_t;

typedef struct {
  uint64_t handle;
  uint32_t kind;    /* KMTL_RES_KIND_* */
  uint32_t usage;   /* KMTL_RES_USAGE_* */
  uint32_t stages;  /* KMTL_RES_STAGE_* */
  uint32_t enc_idx; /* 0-based encoder index inside this command buffer */
} kmtl_gpu_residency_entry_t;

typedef struct {
  kmtl_gpu_residency_entry_t *entries;
  size_t count;
  size_t cap;
} kmtl_gpu_residency_set_t;

#define KMTL_SUBMIT_HOST_PREFLUSHED (1u << 0)

#define KMTL_RT_CAP_SHM_ZERO_COPY (1u << 0)
#define KMTL_RT_CAP_ASYNC_SUBMIT  (1u << 1)
#define KMTL_RT_CAP_DMA_COHERENT  (1u << 2)

typedef struct {
  uint32_t thread_execution_width;
  uint32_t max_total_threads_per_threadgroup;
  uint32_t static_threadgroup_memory_length;
  uint32_t reserved;
} kmtl_gpu_pso_info_t;

typedef struct {
  uint32_t caps;
  int completion_fd; /* -1 when polled via poll_completions */
  uint32_t reserved[2];
} kmtl_gpu_runtime_info_t;

typedef struct {
  uint64_t queue_handle;
  uint32_t client_id;
  uint64_t seq;
  uint64_t commit_flags;
  const uint8_t *cmd_bytes;
  size_t cmd_len;
  const kmtl_gpu_hazard_set_t *hazards;
  uint32_t comp_slot_idx;
  uint32_t comp_gen;
  void *comp_shm_slot;
  uint32_t submit_flags;
  const kmtl_gpu_residency_set_t *residencies;
} kmtl_gpu_submit_batch_t;

typedef struct {
  uint64_t queue_handle;
  uint32_t client_id;
  uint64_t seq;
  int32_t status;
  uint64_t start_ns;
  uint64_t end_ns;
} kmtl_gpu_completion_t;

typedef struct {
  uint64_t compute_dispatches;
  uint64_t compute_barriers;
  uint64_t blit_ops;
  uint64_t render_draws;
  uint64_t queue_submits;
  uint64_t buffers_created;
  uint64_t buffers_destroyed;
  uint64_t textures_created;
  uint64_t textures_destroyed;
  uint64_t psos_created;
  uint64_t psos_destroyed;
  uint64_t staging_copy_bytes;
  uint64_t vram_bytes_live;
  uint64_t kmst_saves;
  uint64_t kmst_restores;
  uint64_t replay_cmds;
} kmtl_gpu_stats_t;

/*
 * Sized and versioned pluggable GPU backend operations table.
 * Intentionally has NO save_blob hook: KMST checkpoints serialize canonical
 * Metal state plus guest resource bytes via buf_sync / tex_xfer only.
 */
typedef struct kmtl_gpu_backend_ops {
  uint32_t struct_size;
  uint32_t abi_version;
  const char *name;

  int32_t (*probe)(const char *subspec, kmtl_gpu_probe_info_t *out_info);
  int32_t (*open)(const kmtl_gpu_open_cfg_t *cfg, void **out_ctx);
  void (*close)(void *ctx);

  uint32_t (*artifact_formats)(void *ctx);

  int32_t (*buf_create)(void *ctx, const kmtl_gpu_buf_desc_t *desc, void **out_buf);
  void (*buf_destroy)(void *ctx, void *buf);
  int32_t (*buf_sync)(void *ctx,
                      void *buf,
                      kmtl_gpu_sync_dir_t dir,
                      uint64_t offset,
                      uint64_t len,
                      void *host_ptr);

  int32_t (*tex_create)(void *ctx, const kmtl_gpu_tex_desc_t *desc, void **out_tex);
  void (*tex_destroy)(void *ctx, void *tex);
  int32_t (*tex_xfer)(void *ctx, void *tex, const kmtl_gpu_tex_xfer_t *xfer);

  int32_t (*pso_create)(void *ctx, const kmtl_gpu_pso_desc_t *desc, void **out_pso);
  void (*pso_destroy)(void *ctx, void *pso);

  int32_t (*submit_cb)(void *ctx, const kmtl_gpu_submit_batch_t *batch);
  int32_t (*poll_completions)(void *ctx,
                              kmtl_gpu_completion_t *out_comps,
                              size_t max_comps,
                              size_t *out_count);

  int32_t (*export_dmabuf)(void *ctx,
                           void *res,
                           bool is_texture,
                           int *out_fd,
                           uint64_t *out_modifier,
                           uint32_t *out_stride);
  int32_t (*quiesce_drain)(void *ctx, uint64_t timeout_ms);
  int32_t (*get_stats)(void *ctx, kmtl_gpu_stats_t *out_stats);

  /* Optional append-only v1 hooks (checked via struct_size). */
  int32_t (*pso_info)(void *ctx, void *pso, kmtl_gpu_pso_info_t *out_info);
  int32_t (*wait_seq)(void *ctx,
                      uint64_t queue_handle,
                      uint32_t client_id,
                      uint64_t target_seq,
                      uint64_t timeout_ms);
  int32_t (*runtime_info)(void *ctx, kmtl_gpu_runtime_info_t *out_info);

  /* Optional append-only graphics, display, and raytracing hooks (checked via struct_size). */
  int32_t (*sampler_create)(void *ctx,
                            uint64_t handle,
                            uint32_t client_id,
                            const struct kmtl_sampler_desc *desc,
                            void **out_sampler);
  void (*sampler_destroy)(void *ctx, void *sampler);
  int32_t (*ds_create)(void *ctx,
                       uint64_t handle,
                       uint32_t client_id,
                       const struct kmtl_depth_stencil_desc *desc,
                       void **out_ds);
  void (*ds_destroy)(void *ctx, void *ds);
  int32_t (*render_pso_create)(void *ctx,
                               const kmtl_gpu_pso_desc_t *vtx_desc,
                               const kmtl_gpu_pso_desc_t *frag_desc,
                               const void *rpd_wire,
                               size_t rpd_wire_len,
                               void **out_pso);
  int32_t (*surface_create)(void *ctx,
                            uint64_t handle,
                            uint32_t client_id,
                            const struct kmtl_surface_desc *desc,
                            struct kmtl_surface_info *out_info,
                            void **out_surface);
  void (*surface_destroy)(void *ctx, void *surface);
  int32_t (*surface_configure)(void *ctx,
                               void *surface,
                               const struct kmtl_surface_desc *desc,
                               struct kmtl_surface_info *out_info);
  int32_t (*surface_acquire)(void *ctx,
                             void *surface,
                             uint64_t drawable_id,
                             uint64_t tex_handle,
                             struct kmtl_drawable_info *out_info,
                             void **out_tex);
  int32_t (*surface_present)(void *ctx,
                             void *surface,
                             const struct kmtl_present_req *req,
                             uint64_t direct_tex_handle);
  int32_t (*accel_build_sizes)(void *ctx,
                               const struct kmtl_accel_build_desc *desc,
                               const struct kmtl_accel_tri_geom *geoms,
                               struct kmtl_accel_sizes *out_sizes);
  int32_t (*accel_create)(void *ctx,
                          uint64_t handle,
                          uint32_t client_id,
                          uint64_t size_bytes,
                          uint64_t guest_va,
                          void **out_accel);
  void (*accel_destroy)(void *ctx, void *accel);
} kmtl_gpu_backend_ops_t;

#define KMTL_GPU_BACKEND_OPS_V1_MIN_SIZE \
  ((uint32_t)offsetof(kmtl_gpu_backend_ops_t, pso_info))

#define KMTL_GPU_OPS_HAS_FIELD(ops, field)                                        \
  ((ops) != NULL &&                                                               \
   (ops)->struct_size >=                                                          \
       (uint32_t)(offsetof(kmtl_gpu_backend_ops_t, field) + sizeof((ops)->field)) && \
   (ops)->field != NULL)

static inline bool kmtl_gpu_backend_ops_has_pso_info(const kmtl_gpu_backend_ops_t *ops) {
  return KMTL_GPU_OPS_HAS_FIELD(ops, pso_info);
}

static inline bool kmtl_gpu_backend_ops_has_wait_seq(const kmtl_gpu_backend_ops_t *ops) {
  return KMTL_GPU_OPS_HAS_FIELD(ops, wait_seq);
}

static inline bool kmtl_gpu_backend_ops_has_runtime_info(const kmtl_gpu_backend_ops_t *ops) {
  return KMTL_GPU_OPS_HAS_FIELD(ops, runtime_info);
}

static inline bool kmtl_gpu_backend_ops_has_sampler(const kmtl_gpu_backend_ops_t *ops) {
  return KMTL_GPU_OPS_HAS_FIELD(ops, sampler_create) &&
         KMTL_GPU_OPS_HAS_FIELD(ops, sampler_destroy);
}

static inline bool kmtl_gpu_backend_ops_has_ds(const kmtl_gpu_backend_ops_t *ops) {
  return KMTL_GPU_OPS_HAS_FIELD(ops, ds_create) && KMTL_GPU_OPS_HAS_FIELD(ops, ds_destroy);
}

static inline bool kmtl_gpu_backend_ops_has_render_pso_create(const kmtl_gpu_backend_ops_t *ops) {
  return KMTL_GPU_OPS_HAS_FIELD(ops, render_pso_create);
}

static inline bool kmtl_gpu_backend_ops_has_surface(const kmtl_gpu_backend_ops_t *ops) {
  return KMTL_GPU_OPS_HAS_FIELD(ops, surface_create) &&
         KMTL_GPU_OPS_HAS_FIELD(ops, surface_destroy) &&
         KMTL_GPU_OPS_HAS_FIELD(ops, surface_configure) &&
         KMTL_GPU_OPS_HAS_FIELD(ops, surface_acquire) &&
         KMTL_GPU_OPS_HAS_FIELD(ops, surface_present);
}

static inline bool kmtl_gpu_backend_ops_has_accel(const kmtl_gpu_backend_ops_t *ops) {
  return KMTL_GPU_OPS_HAS_FIELD(ops, accel_build_sizes) &&
         KMTL_GPU_OPS_HAS_FIELD(ops, accel_create) &&
         KMTL_GPU_OPS_HAS_FIELD(ops, accel_destroy);
}

static inline bool kmtl_gpu_backend_ops_validate(const kmtl_gpu_backend_ops_t *ops) {
  if (!ops) return false;
  if (ops->struct_size < KMTL_GPU_BACKEND_OPS_V1_MIN_SIZE) return false;
  if (ops->abi_version != KMTL_GPU_BACKEND_ABI_VERSION) return false;
  if (!ops->name || ops->name[0] == '\0') return false;
  if (!ops->probe || !ops->open || !ops->close || !ops->artifact_formats) return false;
  if (!ops->buf_create || !ops->buf_destroy || !ops->buf_sync) return false;
  if (!ops->tex_create || !ops->tex_destroy || !ops->tex_xfer) return false;
  if (!ops->pso_create || !ops->pso_destroy) return false;
  if (!ops->submit_cb || !ops->poll_completions) return false;
  if (!ops->export_dmabuf || !ops->quiesce_drain || !ops->get_stats) return false;
  return true;
}

#ifdef __cplusplus
}
#endif

#endif /* KIDO_KMTL_GPU_BACKEND_H */
