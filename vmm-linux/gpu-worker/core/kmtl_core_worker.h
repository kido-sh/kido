/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Backend-agnostic KMTL RPC + KMST v1 worker core driving any implementation
 * of kmtl_gpu_backend_ops_t (zero Vulkan/DRM/Mesa dependencies).
 */
#ifndef KIDO_KMTL_CORE_WORKER_H
#define KIDO_KMTL_CORE_WORKER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kmtl_core_capture.h"
#include "kmtl_core_kmst.h"
#include "kmtl_core_state.h"
#include "kmtl_core_wire.h"
#include "kmtl_gpu_backend.h"
#include "kmtl_proto.h"
#include "kmtl_shm.h"
#include "kmtl_surface.h"
#include "kmtl_core_iosurface.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KMTL_CORE_MAX_FN_NAME 512u
#define KMTL_CORE_DARWIN_PAGE_SIZE 16384u
#define KMTL_CORE_GUEST_VA_BASE  0x0000800000000000ULL
#define KMTL_CORE_GUEST_VA_LIMIT 0x0001000000000000ULL
#define KMTL_CORE_GUEST_VA_GUARD 4096ULL

typedef struct {
  bool active;
  uint32_t client_id;
  uint64_t client_caps;
  uint64_t comp_shm_off;
  uint64_t comp_len;
  uint32_t comp_slot_count;
  uint64_t comp_used_mask;
  uint32_t comp_slot_gen[KMTL_MAX_COMPLETION_SLOTS];
} kmtl_core_client_t;

typedef struct {
  bool active;
  uint64_t handle;
  uint32_t client_id;
  uint64_t resource_options;
  uint64_t shm_offset;
  uint64_t shm_len;
  uint64_t aligned_len;
  uint64_t requested_len;
  uint64_t guest_va;
  uint64_t gpu_write_gen;
  uint64_t last_submit_epoch;
  bool is_private;
  bool is_guest_dmabuf;
  void *backend_buf;
} kmtl_core_buffer_t;

typedef struct {
  uint32_t ref_count;
  uint32_t kind; /* KMST_LIB_SOURCE or KMST_LIB_DATA */
  uint8_t sha256[KMST_SHA256_LEN];
  uint8_t *payload;
  size_t payload_len;
} kmtl_core_lib_blob_t;

typedef struct {
  bool active;
  uint64_t handle;
  uint32_t client_id;
  kmtl_core_lib_blob_t *lib_blob;
} kmtl_core_library_t;

typedef struct {
  void *backend_tex;
  uint64_t root_handle;
  uint32_t root_client_id;
  uint32_t ref_count;
  uint64_t vram_bytes;
  struct kmtl_texture_desc create_desc;
} kmtl_core_tex_shared_t;

typedef struct {
  bool active;
  uint64_t handle;
  uint32_t client_id;
  uint64_t lib_handle;
  kmtl_core_lib_blob_t *lib_blob;
  uint32_t fn_type; /* 1=vertex, 2=fragment, 3=kernel */
  uint8_t lib_sha256[KMST_SHA256_LEN];
  uint8_t sha256[KMST_SHA256_LEN];
  char name[KMTL_CORE_MAX_FN_NAME + 1u];
  uint8_t *payload;
  size_t payload_len;
} kmtl_core_function_t;

typedef struct {
  bool active;
  uint64_t handle;
  uint32_t client_id;
  kmtl_core_lib_blob_t *lib_blob;
  uint8_t fn_sha256[KMST_SHA256_LEN];
  uint8_t lib_sha256[KMST_SHA256_LEN];
  char fn_name[KMTL_CORE_MAX_FN_NAME + 1u];
  uint8_t *fn_payload;
  size_t fn_payload_len;
  uint32_t max_tg;
  uint64_t pso_flags;
  void *backend_pso;
} kmtl_core_pipeline_t;

typedef struct {
  uint64_t seq;
  uint64_t gpu_start_ns;
  uint64_t gpu_end_ns;
} kmtl_core_seq_timing_t;

typedef struct {
  bool active;
  uint64_t handle;
  uint32_t client_id;
  uint32_t comp_slot_idx;
  uint32_t comp_gen;
  uint64_t submitted_seq;
  uint64_t completed_seq;
  int32_t last_error;
  uint64_t error_seq;
  uint64_t last_start_ns;
  uint64_t last_end_ns;
  kmtl_core_seq_timing_t timings[64];
} kmtl_core_queue_t;

typedef struct {
  bool active;
  uint64_t handle;
  uint32_t client_id;
  struct kmtl_texture_desc desc;
  uint32_t flags;
  uint32_t grant_usage_mask;
  uint32_t abs_base_level;
  uint32_t abs_base_slice;
  uint32_t bpp;
  uint64_t total_bytes;
  bool is_alias;
  bool is_view;
  bool is_iosurf_import;
  bool is_surface_drawable;
  bool is_a8;
  bool is_sw_bc;
  uint64_t alias_parent_handle;
  void *backend_tex;
  uint32_t *backing_refcount;
} kmtl_core_texture_t;

typedef struct {
  bool active;
  uint64_t handle;
  uint32_t client_id;
  struct kmtl_sampler_desc desc;
  void *backend_sampler;
} kmtl_core_sampler_t;

typedef struct {
  bool active;
  uint64_t handle;
  uint32_t client_id;
  struct kmtl_depth_stencil_desc desc;
  void *backend_ds;
} kmtl_core_depth_stencil_t;

typedef struct {
  bool active;
  uint64_t handle;
  uint32_t client_id;
  uint64_t signaled_value;
} kmtl_core_event_t;

typedef struct {
  bool active;
  uint64_t handle;
  uint32_t client_id;
  uint64_t size_bytes;
  uint64_t guest_va;
  void *backend_accel;
} kmtl_core_accel_t;

typedef struct {
  bool active;
  uint64_t handle;
  uint32_t client_id;
  kmtl_core_lib_blob_t *vtx_lib_blob;
  uint8_t vtx_sha256[KMST_SHA256_LEN];
  uint8_t vtx_lib_sha256[KMST_SHA256_LEN];
  char vtx_name[KMTL_CORE_MAX_FN_NAME + 1u];
  uint8_t *vtx_payload;
  size_t vtx_payload_len;
  bool has_frag;
  kmtl_core_lib_blob_t *frag_lib_blob;
  uint8_t frag_sha256[KMST_SHA256_LEN];
  uint8_t frag_lib_sha256[KMST_SHA256_LEN];
  char frag_name[KMTL_CORE_MAX_FN_NAME + 1u];
  uint8_t *frag_payload;
  size_t frag_payload_len;
  uint8_t *desc_payload;
  size_t desc_len;
  void *backend_pso;
} kmtl_core_render_pso_t;

typedef struct {
  uint64_t queue_handle;
  uint32_t client_id;
  uint64_t seq;
  uint64_t epoch;
} kmtl_core_inflight_t;

typedef struct {
  uint64_t shm_offset;
  uint64_t shm_len;
  uint64_t retire_epoch;
} kmtl_core_deferred_shm_t;

typedef struct {
  const kmtl_gpu_backend_ops_t *ops;
  void *backend_ctx;
  kmtl_gpu_probe_info_t dev_info;
  kmtl_gpu_runtime_info_t rt_info;

  uint8_t *shm_base;
  uint64_t shm_size;
  int shm_fd;
  uint32_t host_page_size;
  kmtl_shm_alloc_t shm_alloc;

  kmtl_worker_quotas_t quotas;
  kmtl_handle_alloc_t handles;
  kmtl_gpu_stats_t core_stats;

  kmtl_core_client_t *clients;
  size_t clients_cap;
  kmtl_core_buffer_t *buffers;
  size_t buffers_cap;
  kmtl_core_library_t *libraries;
  size_t libraries_cap;
  kmtl_core_function_t *functions;
  size_t functions_cap;
  kmtl_core_pipeline_t *pipelines;
  size_t pipelines_cap;
  kmtl_core_queue_t *queues;
  size_t queues_cap;
  kmtl_core_texture_t *textures;
  size_t textures_cap;
  kmtl_core_sampler_t *samplers;
  size_t samplers_cap;
  kmtl_core_depth_stencil_t *depth_stencils;
  size_t depth_stencils_cap;
  kmtl_core_render_pso_t *render_psos;
  size_t render_psos_cap;
  kmtl_core_event_t *events;
  size_t events_cap;
  kmtl_core_accel_t *accels;
  size_t accels_cap;

  kmtl_surface_table_t surfaces;
  bool surfaces_init;
  bool has_display;
  uint32_t display_width;
  uint32_t display_height;
  uint64_t display_present_seq;

  uint64_t va_next;

  kmtl_core_inflight_t *inflight;
  size_t inflight_count;
  size_t inflight_cap;
  kmtl_core_deferred_shm_t *deferred_shm;
  size_t deferred_shm_count;
  size_t deferred_shm_cap;
  uint64_t submit_epoch;
  uint64_t last_submit_ns;
  bool fatal_error;

  kido_vk_iosurf_table_t iosurfaces;

  uint64_t vram_bytes_live;
  kmtl_capture_writer_t capture;
  bool capture_enabled;
} kmtl_core_worker_t;

typedef struct {
  uint8_t *shm_base;
  uint64_t shm_size;
  int shm_fd;
  uint32_t host_page_size;
  const char *subspec;
  const char *cache_dir;
  const char *air_cache_dir;
  const char *air_cache_mode;
  const char *capture_path; /* NULL => check KIDO_KMTL_CAPTURE env */
  uint32_t open_flags;
  int display_frame_fd;
  int display_notify_fd;
  uint32_t display_width;
  uint32_t display_height;
  bool headless_display;
  const char *kms_display_spec;
  kmtl_worker_quotas_t quotas;
} kmtl_core_worker_cfg_t;

bool kmtl_core_worker_init(kmtl_core_worker_t *w,
                           const kmtl_core_worker_cfg_t *cfg,
                           const kmtl_gpu_backend_ops_t *ops);
bool kmtl_core_worker_reset_all(kmtl_core_worker_t *w);
void kmtl_core_worker_destroy(kmtl_core_worker_t *w);

/* Dispatch one framed request in-process (returns true if connection remains healthy). */
bool kmtl_core_worker_dispatch(kmtl_core_worker_t *w,
                               uint8_t frame_kind,
                               const struct kmtl_req_hdr *req,
                               const uint8_t *in_buf,
                               uint32_t in_len,
                               uint32_t out_cap,
                               int *passed_fd_io,
                               struct kmtl_resp_hdr *out_resp,
                               uint8_t **out_extra,
                               size_t *out_extra_len);

/* Run UDS RPC server loop over sock_fd until EOF/error. */
bool kmtl_core_worker_serve_fd(kmtl_core_worker_t *w, int sock_fd);

/* Internal helpers shared with kmtl_core_worker_kmst.c */
bool kmtl_core_handle_in_use(void *ctx, uint64_t handle);
kmtl_core_client_t *kmtl_core_find_client(kmtl_core_worker_t *w, uint32_t client_id);
kmtl_core_buffer_t *kmtl_core_find_buffer(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid);
kmtl_core_texture_t *kmtl_core_find_texture(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid);
kmtl_core_library_t *kmtl_core_find_library(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid);
kmtl_core_function_t *kmtl_core_find_function(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid);
kmtl_core_pipeline_t *kmtl_core_find_pipeline(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid);
kmtl_core_queue_t *kmtl_core_find_queue(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid);
kmtl_core_sampler_t *kmtl_core_find_sampler(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid);
kmtl_core_depth_stencil_t *kmtl_core_find_ds(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid);
kmtl_core_render_pso_t *kmtl_core_find_rpso(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid);
kmtl_core_accel_t *kmtl_core_find_accel(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid);
bool kmtl_core_tex_owned_by_surface(const kmtl_core_worker_t *w, uint64_t tex_handle);
bool kmtl_core_va_alloc(kmtl_core_worker_t *w, uint64_t requested_len, uint64_t *out_va);
void kmtl_core_va_bump(kmtl_core_worker_t *w, uint64_t guest_va, uint64_t requested_len);
void kmtl_core_release_client_disp_rt(kmtl_core_worker_t *w, uint32_t cid);
void kmtl_core_reset_disp_rt(kmtl_core_worker_t *w);
void kmtl_core_destroy_disp_rt(kmtl_core_worker_t *w, bool clean_backend);
bool kmtl_core_worker_dispatch_disp(kmtl_core_worker_t *w,
                                    const struct kmtl_req_hdr *req,
                                    const uint8_t *in_buf,
                                    uint32_t in_len,
                                    uint32_t out_cap,
                                    struct kmtl_resp_hdr *out_resp,
                                    uint8_t **out_extra,
                                    size_t *out_extra_len);
bool kmtl_core_worker_dispatch_rt(kmtl_core_worker_t *w,
                                  uint8_t frame_kind,
                                  const struct kmtl_req_hdr *req,
                                  const uint8_t *in_buf,
                                  uint32_t in_len,
                                  uint32_t out_cap,
                                  int *passed_fd_io,
                                  struct kmtl_resp_hdr *out_resp,
                                  uint8_t **out_extra,
                                  size_t *out_extra_len);
bool kmtl_core_lookup_tex_info_cb(void *ctx,
                                  uint32_t client_id,
                                  uint64_t handle,
                                  kmtl_cmd_tex_info_t *out_info);

bool kmtl_core_surface_validate_present_cb(void *ctx,
                                           uint32_t client_id,
                                           uint64_t surface_handle,
                                           uint64_t drawable_id);
void kmtl_core_release_cb_presents(kmtl_core_worker_t *w,
                                   uint32_t client_id,
                                   const uint8_t *cmd_bytes,
                                   size_t cmd_len);
bool kmtl_core_alloc_surface_drawable_tex(kmtl_core_worker_t *w,
                                          uint32_t client_id,
                                          uint64_t tex_handle,
                                          uint32_t width,
                                          uint32_t height,
                                          uint32_t pixel_format,
                                          bool framebuffer_only,
                                          kmtl_core_texture_t **out_tex);
kmtl_core_lib_blob_t *kmtl_core_lib_blob_create(uint32_t kind,
                                                const uint8_t sha256[KMST_SHA256_LEN],
                                                const uint8_t *data,
                                                size_t len);
kmtl_core_lib_blob_t *kmtl_core_lib_blob_retain(kmtl_core_lib_blob_t *b);
void kmtl_core_lib_blob_release(kmtl_core_lib_blob_t *b);
void kmtl_core_iosurf_drop_cb(void *backing, void *ctx);
void kmtl_core_release_texture_slot(kmtl_core_worker_t *w, kmtl_core_texture_t *t);
bool kmtl_core_worker_dispatch_gfx(kmtl_core_worker_t *w,
                                   const struct kmtl_req_hdr *req,
                                   const uint8_t *in_buf,
                                   uint32_t in_len,
                                   uint32_t out_cap,
                                   struct kmtl_resp_hdr *out_resp,
                                   uint8_t **out_extra,
                                   size_t *out_extra_len);

uint32_t kmtl_core_detect_msl_fn_type(const uint8_t *payload, size_t slen, const char *name);
bool kmtl_core_check_lib_quota(const kmtl_core_worker_t *w,
                               uint32_t cid,
                               uint32_t kind,
                               size_t add_bytes);
bool kmtl_core_check_lib_quota_ex(const kmtl_core_worker_t *w,
                                  uint32_t kind,
                                  size_t single_bytes,
                                  size_t pending_total_bytes);
bool kmtl_core_check_fn_quota(const kmtl_core_worker_t *w, uint32_t cid, size_t add_bytes);
void kmtl_core_deferred_shm_free_or_now(kmtl_core_worker_t *w,
                                        uint64_t shm_off,
                                        uint64_t shm_len,
                                        uint64_t last_submit_epoch);
void kmtl_core_reap_deferred_shm(kmtl_core_worker_t *w);
void kmtl_core_retire_completions(kmtl_core_worker_t *w);
bool kmtl_core_reserve_inflight_slot(kmtl_core_worker_t *w);
bool kmtl_core_track_inflight_submit(kmtl_core_worker_t *w,
                                     uint64_t queue_handle,
                                     uint32_t client_id,
                                     uint64_t seq,
                                     uint64_t epoch);
void kmtl_core_handle_diff_buffer(kmtl_core_worker_t *w,
                                  const struct kmtl_req_hdr *req,
                                  const uint8_t *in_buf,
                                  uint32_t in_len,
                                  uint32_t out_cap,
                                  struct kmtl_resp_hdr *out_resp,
                                  uint8_t **out_extra,
                                  size_t *out_extra_len);
bool kmtl_core_write_tex_pixels(kmtl_core_worker_t *w, kmst_buf_t *sec, kmtl_core_texture_t *t);
int32_t kmtl_core_kmst_save(kmtl_core_worker_t *w,
                            uint32_t slot_id,
                            uint32_t slot_gen,
                            bool allow_graphics,
                            uint64_t drain_timeout_ms,
                            uint64_t max_blob_bytes,
                            kmst_buf_t *out_blob);
bool kmtl_core_kmst_restore(kmtl_core_worker_t *w,
                            uint32_t target_slot,
                            const uint8_t *blob,
                            size_t blob_len,
                            char *err_buf,
                            size_t err_cap);
uint64_t kmtl_core_count_live_objects(const kmtl_core_worker_t *w);

#ifdef __cplusplus
}
#endif

#endif /* KIDO_KMTL_CORE_WORKER_H */
