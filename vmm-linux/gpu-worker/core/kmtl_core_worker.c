/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "kmtl_core_worker.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static uint64_t align_up_u64(uint64_t v, uint64_t a) {
  if (a <= 1ULL) return v;
  uint64_t r = v % a;
  if (r == 0ULL) return v;
  if (v > UINT64_MAX - (a - r)) return 0ULL;
  return v + (a - r);
}

static uint32_t count_active_clients(const kmtl_core_worker_t *w) {
  uint32_t n = 0u;
  for (size_t i = 0u; i < w->clients_cap; i++) {
    if (w->clients[i].active) n++;
  }
  return n;
}

static uint32_t count_client_buffers(const kmtl_core_worker_t *w, uint32_t cid) {
  uint32_t n = 0u;
  for (size_t i = 0u; i < w->buffers_cap; i++) {
    if (w->buffers[i].active && w->buffers[i].client_id == cid) n++;
  }
  return n;
}

static uint32_t count_client_libs(const kmtl_core_worker_t *w, uint32_t cid) {
  uint32_t n = 0u;
  for (size_t i = 0u; i < w->libraries_cap; i++) {
    if (w->libraries[i].active && w->libraries[i].client_id == cid) n++;
  }
  return n;
}

static uint32_t count_client_fns(const kmtl_core_worker_t *w, uint32_t cid) {
  uint32_t n = 0u;
  for (size_t i = 0u; i < w->functions_cap; i++) {
    if (w->functions[i].active && w->functions[i].client_id == cid) n++;
  }
  return n;
}

static uint32_t count_client_psos(const kmtl_core_worker_t *w, uint32_t cid) {
  uint32_t n = 0u;
  for (size_t i = 0u; i < w->pipelines_cap; i++) {
    if (w->pipelines[i].active && w->pipelines[i].client_id == cid) n++;
  }
  return n;
}

static uint32_t count_client_queues(const kmtl_core_worker_t *w, uint32_t cid) {
  uint32_t n = 0u;
  for (size_t i = 0u; i < w->queues_cap; i++) {
    if (w->queues[i].active && w->queues[i].client_id == cid) n++;
  }
  return n;
}

static uint64_t kmst_max_blob_limit(const kmtl_core_worker_t *w) {
  const uint64_t k_min = 512ULL << 20;
  const uint64_t k_max = 2ULL << 30;
  const uint64_t k_overhead = 64ULL << 20;
  uint64_t vram = w ? w->quotas.max_vram_bytes : 0ULL;
  uint64_t vplus = (vram > UINT64_MAX - k_overhead) ? UINT64_MAX : (vram + k_overhead);
  uint64_t cap = vplus > k_min ? vplus : k_min;
  return cap > k_max ? k_max : cap;
}

static void release_buffer_slot(kmtl_core_worker_t *w, kmtl_core_buffer_t *b) {
  if (!b || !b->active) return;
  if (b->backend_buf && w->ops && w->backend_ctx) {
    w->ops->buf_destroy(w->backend_ctx, b->backend_buf);
  }
  if (b->is_private) {
    if (w->vram_bytes_live >= b->aligned_len) w->vram_bytes_live -= b->aligned_len;
  } else if (b->shm_offset != KMTL_SHM_OFFSET_NONE && b->shm_len > 0ULL) {
    kmtl_core_deferred_shm_free_or_now(w, b->shm_offset, b->shm_len, b->last_submit_epoch);
  }
  w->core_stats.buffers_destroyed++;
  memset(b, 0, sizeof(*b));
}

static void release_client_objects(kmtl_core_worker_t *w, uint32_t cid) {
  if (w->iosurfaces.initialized) {
    kido_vk_iosurf_release_client(&w->iosurfaces, cid, kmtl_core_iosurf_drop_cb, w);
  }
  for (size_t i = 0u; i < w->buffers_cap; i++) {
    if (w->buffers[i].active && w->buffers[i].client_id == cid) {
      release_buffer_slot(w, &w->buffers[i]);
    }
  }
  for (size_t i = 0u; i < w->textures_cap; i++) {
    if (w->textures[i].active && w->textures[i].client_id == cid) {
      kmtl_core_release_texture_slot(w, &w->textures[i]);
    }
  }
  for (size_t i = 0u; i < w->pipelines_cap; i++) {
    if (w->pipelines[i].active && w->pipelines[i].client_id == cid) {
      if (w->pipelines[i].backend_pso && w->ops && w->backend_ctx) {
        w->ops->pso_destroy(w->backend_ctx, w->pipelines[i].backend_pso);
      }
      kmtl_core_lib_blob_release(w->pipelines[i].lib_blob);
      free(w->pipelines[i].fn_payload);
      w->core_stats.psos_destroyed++;
      memset(&w->pipelines[i], 0, sizeof(w->pipelines[i]));
    }
  }
  for (size_t i = 0u; i < w->render_psos_cap; i++) {
    if (w->render_psos[i].active && w->render_psos[i].client_id == cid) {
      if (w->render_psos[i].backend_pso && w->ops && w->backend_ctx) {
        w->ops->pso_destroy(w->backend_ctx, w->render_psos[i].backend_pso);
      }
      kmtl_core_lib_blob_release(w->render_psos[i].vtx_lib_blob);
      kmtl_core_lib_blob_release(w->render_psos[i].frag_lib_blob);
      free(w->render_psos[i].vtx_payload);
      free(w->render_psos[i].frag_payload);
      free(w->render_psos[i].desc_payload);
      w->core_stats.psos_destroyed++;
      memset(&w->render_psos[i], 0, sizeof(w->render_psos[i]));
    }
  }
  for (size_t i = 0u; i < w->functions_cap; i++) {
    if (w->functions[i].active && w->functions[i].client_id == cid) {
      kmtl_core_lib_blob_release(w->functions[i].lib_blob);
      free(w->functions[i].payload);
      memset(&w->functions[i], 0, sizeof(w->functions[i]));
    }
  }
  for (size_t i = 0u; i < w->libraries_cap; i++) {
    if (w->libraries[i].active && w->libraries[i].client_id == cid) {
      kmtl_core_lib_blob_release(w->libraries[i].lib_blob);
      memset(&w->libraries[i], 0, sizeof(w->libraries[i]));
    }
  }
  for (size_t i = 0u; i < w->queues_cap; i++) {
    if (w->queues[i].active && w->queues[i].client_id == cid) {
      memset(&w->queues[i], 0, sizeof(w->queues[i]));
    }
  }
  for (size_t i = 0u; i < w->samplers_cap; i++) {
    if (w->samplers[i].active && w->samplers[i].client_id == cid) {
      if (w->samplers[i].backend_sampler && kmtl_gpu_backend_ops_has_sampler(w->ops)) {
        w->ops->sampler_destroy(w->backend_ctx, w->samplers[i].backend_sampler);
      }
      memset(&w->samplers[i], 0, sizeof(w->samplers[i]));
    }
  }
  for (size_t i = 0u; i < w->depth_stencils_cap; i++) {
    if (w->depth_stencils[i].active && w->depth_stencils[i].client_id == cid) {
      if (w->depth_stencils[i].backend_ds && kmtl_gpu_backend_ops_has_ds(w->ops)) {
        w->ops->ds_destroy(w->backend_ctx, w->depth_stencils[i].backend_ds);
      }
      memset(&w->depth_stencils[i], 0, sizeof(w->depth_stencils[i]));
    }
  }
  kmtl_core_release_client_disp_rt(w, cid);
}

bool kmtl_core_worker_reset_all(kmtl_core_worker_t *w) {
  if (!w) return false;
  if (w->ops && w->backend_ctx) {
    int32_t qrc = w->ops->quiesce_drain(w->backend_ctx, w->quotas.drain_timeout_ms);
    if (qrc != KMTL_OK) {
      /* Never free SHM or GPU resources while DMA may still be active. */
      return false;
    }
    kmtl_gpu_completion_t discard[32];
    size_t n = 0u;
    while (w->ops->poll_completions(w->backend_ctx, discard, 32u, &n) == KMTL_OK && n > 0u) {
      /* Discard stale completions before resetting handle space. */
    }
  }
  w->inflight_count = 0u;
  w->deferred_shm_count = 0u;
  for (size_t i = 0u; i < w->clients_cap; i++) {
    if (!w->clients[i].active) continue;
    uint32_t cid = w->clients[i].client_id;
    release_client_objects(w, cid);
    if (w->clients[i].comp_len > 0ULL) {
      kmtl_shm_free(&w->shm_alloc, w->clients[i].comp_shm_off, w->clients[i].comp_len);
    }
    memset(&w->clients[i], 0, sizeof(w->clients[i]));
  }
  /* Sweep any orphaned objects. */
  for (size_t i = 0u; i < w->buffers_cap; i++) {
    if (w->buffers[i].active) release_buffer_slot(w, &w->buffers[i]);
  }
  for (size_t i = 0u; i < w->textures_cap; i++) {
    if (w->textures[i].active) kmtl_core_release_texture_slot(w, &w->textures[i]);
  }
  for (size_t i = 0u; i < w->pipelines_cap; i++) {
    if (w->pipelines[i].active) {
      if (w->pipelines[i].backend_pso && w->ops && w->backend_ctx) {
        w->ops->pso_destroy(w->backend_ctx, w->pipelines[i].backend_pso);
      }
      kmtl_core_lib_blob_release(w->pipelines[i].lib_blob);
      free(w->pipelines[i].fn_payload);
      memset(&w->pipelines[i], 0, sizeof(w->pipelines[i]));
    }
  }
  for (size_t i = 0u; i < w->render_psos_cap; i++) {
    if (w->render_psos[i].active) {
      if (w->render_psos[i].backend_pso && w->ops && w->backend_ctx) {
        w->ops->pso_destroy(w->backend_ctx, w->render_psos[i].backend_pso);
      }
      kmtl_core_lib_blob_release(w->render_psos[i].vtx_lib_blob);
      kmtl_core_lib_blob_release(w->render_psos[i].frag_lib_blob);
      free(w->render_psos[i].vtx_payload);
      free(w->render_psos[i].frag_payload);
      free(w->render_psos[i].desc_payload);
      memset(&w->render_psos[i], 0, sizeof(w->render_psos[i]));
    }
  }
  for (size_t i = 0u; i < w->functions_cap; i++) {
    if (w->functions[i].active) {
      kmtl_core_lib_blob_release(w->functions[i].lib_blob);
      free(w->functions[i].payload);
      memset(&w->functions[i], 0, sizeof(w->functions[i]));
    }
  }
  for (size_t i = 0u; i < w->libraries_cap; i++) {
    if (w->libraries[i].active) {
      kmtl_core_lib_blob_release(w->libraries[i].lib_blob);
      memset(&w->libraries[i], 0, sizeof(w->libraries[i]));
    }
  }
  for (size_t i = 0u; i < w->samplers_cap; i++) {
    if (w->samplers[i].active) {
      if (w->samplers[i].backend_sampler && kmtl_gpu_backend_ops_has_sampler(w->ops)) {
        w->ops->sampler_destroy(w->backend_ctx, w->samplers[i].backend_sampler);
      }
      memset(&w->samplers[i], 0, sizeof(w->samplers[i]));
    }
  }
  for (size_t i = 0u; i < w->depth_stencils_cap; i++) {
    if (w->depth_stencils[i].active) {
      if (w->depth_stencils[i].backend_ds && kmtl_gpu_backend_ops_has_ds(w->ops)) {
        w->ops->ds_destroy(w->backend_ctx, w->depth_stencils[i].backend_ds);
      }
      memset(&w->depth_stencils[i], 0, sizeof(w->depth_stencils[i]));
    }
  }
  kmtl_core_reset_disp_rt(w);
  if (w->iosurfaces.initialized) {
    kido_vk_iosurf_table_clear(&w->iosurfaces, kmtl_core_iosurf_drop_cb, w);
  }
  kmtl_shm_destroy(&w->shm_alloc);
  (void)kmtl_shm_init(&w->shm_alloc, w->shm_size);
  kmtl_handle_alloc_init(&w->handles);
  w->va_next = KMTL_CORE_GUEST_VA_BASE;
  w->display_present_seq = 0ULL;
  w->vram_bytes_live = 0ULL;
  w->deferred_shm_count = 0u;
  w->inflight_count = 0u;
  return true;
}

bool kmtl_core_worker_init(kmtl_core_worker_t *w,
                           const kmtl_core_worker_cfg_t *cfg,
                           const kmtl_gpu_backend_ops_t *ops) {
  if (!w || !cfg || !kmtl_gpu_backend_ops_validate(ops)) return false;
  if (!cfg->shm_base || cfg->shm_size < KMTL_CORE_DARWIN_PAGE_SIZE) return false;

  memset(w, 0, sizeof(*w));
  w->ops = ops;
  w->shm_base = cfg->shm_base;
  w->shm_size = cfg->shm_size;
  w->shm_fd = cfg->shm_fd;
  w->host_page_size =
      (cfg->host_page_size >= KMTL_CORE_DARWIN_PAGE_SIZE) ? cfg->host_page_size
                                                          : KMTL_CORE_DARWIN_PAGE_SIZE;
  w->quotas = cfg->quotas;
  if (w->quotas.max_clients == 0u) kmtl_worker_quotas_init_defaults(&w->quotas);
  if (w->quotas.max_lib_source_bytes == 0ULL) {
    w->quotas.max_lib_source_bytes = KMTL_CORE_MAX_LIB_SOURCE_BYTES;
  }
  if (w->quotas.max_total_lib_source_bytes == 0ULL) {
    w->quotas.max_total_lib_source_bytes = KMTL_CORE_MAX_TOTAL_LIB_SOURCE_BYTES;
  }
  if (w->quotas.max_total_lib_binary_bytes == 0ULL) {
    w->quotas.max_total_lib_binary_bytes = KMTL_CORE_MAX_TOTAL_LIB_BINARY_BYTES;
  }
  if (w->quotas.max_total_fn_bytes == 0ULL) {
    w->quotas.max_total_fn_bytes = KMTL_CORE_MAX_TOTAL_FN_BYTES;
  }
  w->rt_info.completion_fd = -1;
  w->capture.fd = -1;
  w->va_next = KMTL_CORE_GUEST_VA_BASE;
  w->display_width = cfg->display_width ? cfg->display_width : KMTL_DISP_DEF_W;
  w->display_height = cfg->display_height ? cfg->display_height : KMTL_DISP_DEF_H;
  w->has_display = cfg->headless_display || cfg->display_frame_fd >= 0 ||
                   (cfg->kms_display_spec != NULL && cfg->kms_display_spec[0] != '\0');

  kmtl_handle_alloc_init(&w->handles);
  if (!kmtl_shm_init(&w->shm_alloc, w->shm_size)) return false;
  w->surfaces_init = kmtl_surface_table_init(&w->surfaces, NULL);
  if (w->surfaces_init) kmtl_surface_table_set_quota(&w->surfaces, KMTL_MAX_SURFACES_PER_CLIENT);
  if (!kido_vk_iosurf_table_init(&w->iosurfaces, KMTL_MAX_IOSURF_GLOBAL, KMTL_MAX_IOSURF_CLIENT)) {
    kmtl_surface_table_destroy(&w->surfaces);
    kmtl_shm_destroy(&w->shm_alloc);
    return false;
  }

  if (ops->probe(cfg->subspec, &w->dev_info) != KMTL_OK) {
    kido_vk_iosurf_table_destroy(&w->iosurfaces, NULL, NULL);
    kmtl_surface_table_destroy(&w->surfaces);
    kmtl_shm_destroy(&w->shm_alloc);
    return false;
  }

  kmtl_gpu_open_cfg_t ocfg = {
      .shm_base = w->shm_base,
      .shm_size = w->shm_size,
      .shm_fd = w->shm_fd,
      .host_page_size = w->host_page_size,
      .max_vram_bytes = w->quotas.max_vram_bytes,
      .max_inflight_cmds = w->quotas.max_inflight_cmds,
      .drain_timeout_ms = w->quotas.drain_timeout_ms,
      .fence_timeout_ms = w->quotas.fence_timeout_ms,
      .compile_timeout_ms = w->quotas.compile_timeout_ms,
      .subspec = cfg->subspec,
      .cache_dir = cfg->cache_dir,
      .air_cache_dir = cfg->air_cache_dir,
      .air_cache_mode = cfg->air_cache_mode,
      .open_flags = cfg->open_flags,
      .display_frame_fd = cfg->display_frame_fd,
      .display_notify_fd = cfg->display_notify_fd,
      .display_width = w->display_width,
      .display_height = w->display_height,
      .headless_display = cfg->headless_display,
      .kms_display_spec = cfg->kms_display_spec,
  };
  if (ops->open(&ocfg, &w->backend_ctx) != KMTL_OK) {
    kido_vk_iosurf_table_destroy(&w->iosurfaces, NULL, NULL);
    kmtl_surface_table_destroy(&w->surfaces);
    kmtl_shm_destroy(&w->shm_alloc);
    return false;
  }
  w->dev_info.feature_flags |= KMTL_FEAT_GPU_ADDRESS;
  if (w->has_display) w->dev_info.feature_flags |= KMTL_FEAT_DISPLAY;
  if (kmtl_gpu_backend_ops_has_runtime_info(ops)) {
    kmtl_gpu_runtime_info_t rti = {.caps = 0u, .completion_fd = -1};
    if (ops->runtime_info(w->backend_ctx, &rti) == KMTL_OK) {
      w->rt_info = rti;
      if ((rti.caps & KMTL_RT_CAP_DMA_COHERENT) != 0u) {
        w->dev_info.feature_flags |= KMTL_FEAT_DMA_COHERENT;
      } else if ((rti.caps & KMTL_RT_CAP_SHM_ZERO_COPY) != 0u) {
        w->dev_info.feature_flags &= ~KMTL_FEAT_DMA_COHERENT;
      }
    }
  }

  if (cfg->capture_path && cfg->capture_path[0] != '\0') {
    w->capture_enabled = kmtl_capture_open(&w->capture, cfg->capture_path, w->shm_size);
  } else {
    w->capture_enabled = kmtl_capture_open_from_env(&w->capture, w->shm_size);
  }
  return true;
}

void kmtl_core_worker_destroy(kmtl_core_worker_t *w) {
  if (!w) return;
  bool clean = kmtl_core_worker_reset_all(w);
  if (!clean) {
    /* Quiesce failed (e.g. device lost): release host-only blobs without touching live GPU res. */
    for (size_t i = 0u; i < w->pipelines_cap; i++) {
      if (w->pipelines[i].active) {
        kmtl_core_lib_blob_release(w->pipelines[i].lib_blob);
        free(w->pipelines[i].fn_payload);
      }
    }
    for (size_t i = 0u; i < w->render_psos_cap; i++) {
      if (w->render_psos[i].active) {
        kmtl_core_lib_blob_release(w->render_psos[i].vtx_lib_blob);
        kmtl_core_lib_blob_release(w->render_psos[i].frag_lib_blob);
        free(w->render_psos[i].vtx_payload);
        free(w->render_psos[i].frag_payload);
        free(w->render_psos[i].desc_payload);
      }
    }
    for (size_t i = 0u; i < w->functions_cap; i++) {
      if (w->functions[i].active) {
        kmtl_core_lib_blob_release(w->functions[i].lib_blob);
        free(w->functions[i].payload);
      }
    }
    for (size_t i = 0u; i < w->libraries_cap; i++) {
      if (w->libraries[i].active) kmtl_core_lib_blob_release(w->libraries[i].lib_blob);
    }
  }
  kmtl_core_destroy_disp_rt(w, clean);
  if (w->capture_enabled) {
    kmtl_capture_close(&w->capture);
    w->capture_enabled = false;
  }
  if (w->ops && w->backend_ctx) {
    w->ops->close(w->backend_ctx);
    w->backend_ctx = NULL;
  }
  if (w->iosurfaces.initialized) {
    kido_vk_iosurf_table_destroy(&w->iosurfaces, clean ? kmtl_core_iosurf_drop_cb : NULL, w);
  }
  free(w->clients);
  free(w->buffers);
  free(w->libraries);
  free(w->functions);
  free(w->pipelines);
  free(w->queues);
  free(w->textures);
  free(w->samplers);
  free(w->depth_stencils);
  free(w->render_psos);
  free(w->inflight);
  free(w->deferred_shm);
  kmtl_shm_destroy(&w->shm_alloc);
  memset(w, 0, sizeof(*w));
  w->rt_info.completion_fd = -1;
  w->capture.fd = -1;
}

static bool lookup_buf_cb(void *ctx, uint32_t cid, uint64_t handle, uint64_t *out_len) {
  kmtl_core_worker_t *w = (kmtl_core_worker_t *)ctx;
  kmtl_core_buffer_t *b = kmtl_core_find_buffer(w, handle, cid);
  if (!b) return false;
  if (out_len) *out_len = b->aligned_len;
  return true;
}

static bool lookup_tex_cb(void *ctx, uint32_t cid, uint64_t handle) {
  return kmtl_core_find_texture((kmtl_core_worker_t *)ctx, handle, cid) != NULL;
}

static bool lookup_pso_cb(void *ctx, uint32_t cid, uint64_t handle, bool is_render) {
  kmtl_core_worker_t *w = (kmtl_core_worker_t *)ctx;
  if (is_render) return kmtl_core_find_rpso(w, handle, cid) != NULL;
  return kmtl_core_find_pipeline(w, handle, cid) != NULL;
}

static bool lookup_tex_desc_cb(void *ctx,
                               uint32_t cid,
                               uint64_t handle,
                               struct kmtl_texture_desc *out_desc) {
  kmtl_core_texture_t *t = kmtl_core_find_texture((kmtl_core_worker_t *)ctx, handle, cid);
  if (!t) return false;
  if (out_desc) *out_desc = t->desc;
  return true;
}

static bool lookup_samp_cb(void *ctx, uint32_t cid, uint64_t handle) {
  return kmtl_core_find_sampler((kmtl_core_worker_t *)ctx, handle, cid) != NULL;
}

static bool lookup_ds_cb(void *ctx, uint32_t cid, uint64_t handle) {
  return kmtl_core_find_ds((kmtl_core_worker_t *)ctx, handle, cid) != NULL;
}

static bool lookup_accel_cb(void *ctx, uint32_t cid, uint64_t handle) {
  return kmtl_core_find_accel((kmtl_core_worker_t *)ctx, handle, cid) != NULL;
}

static void retire_backend_completions(kmtl_core_worker_t *w) {
  kmtl_core_retire_completions(w);
}

static bool set_extra_copy(const void *src, size_t len, uint32_t out_cap,
                           struct kmtl_resp_hdr *resp, uint8_t **out_extra,
                           size_t *out_extra_len) {
  if (len == 0u) {
    resp->extra_len = 0u;
    return true;
  }
  if (len > (size_t)out_cap) {
    resp->status = KMTL_ERR_NOSPC;
    resp->extra_len = 0u;
    return false;
  }
  uint8_t *buf = (uint8_t *)malloc(len);
  if (!buf) {
    resp->status = KMTL_ERR_NOMEM;
    resp->extra_len = 0u;
    return false;
  }
  memcpy(buf, src, len);
  resp->extra_len = (uint32_t)len;
  *out_extra = buf;
  *out_extra_len = len;
  return true;
}

static void capture_shared_buffers_for_hazards(kmtl_core_worker_t *w,
                                               uint32_t cid,
                                               const kmtl_gpu_hazard_set_t *hs) {
  if (!w->capture_enabled || !kmtl_capture_is_active(&w->capture) || !hs) return;
  for (size_t i = 0u; i < hs->count; i++) {
    if (hs->entries[i].is_texture) continue;
    kmtl_core_buffer_t *b = kmtl_core_find_buffer(w, hs->entries[i].resource_handle, cid);
    if (!b || b->is_private || b->shm_offset == KMTL_SHM_OFFSET_NONE || b->shm_len == 0ULL) {
      continue;
    }
    uint64_t off = hs->entries[i].offset;
    uint64_t len = hs->entries[i].length;
    if (off >= b->shm_len) continue;
    if (len == 0ULL || len > b->shm_len - off) len = b->shm_len - off;
    if (b->shm_offset <= w->shm_size && off <= w->shm_size - b->shm_offset &&
        len <= w->shm_size - b->shm_offset - off) {
      (void)kmtl_capture_write_shm(&w->capture, b->shm_offset + off,
                                   w->shm_base + b->shm_offset + off, len);
    }
  }
}

bool kmtl_core_worker_dispatch(kmtl_core_worker_t *w,
                               uint8_t frame_kind,
                               const struct kmtl_req_hdr *req,
                               const uint8_t *in_buf,
                               uint32_t in_len,
                               uint32_t out_cap,
                               int *passed_fd_io,
                               struct kmtl_resp_hdr *out_resp,
                               uint8_t **out_extra,
                               size_t *out_extra_len) {
  if (!w || !req || !out_resp || !out_extra || !out_extra_len) return false;
  memset(out_resp, 0, sizeof(*out_resp));
  *out_extra = NULL;
  *out_extra_len = 0u;

  if (frame_kind == KMTL_FRAME_VMM_RESET) {
    if (!kmtl_core_worker_reset_all(w)) {
      w->fatal_error = true;
      out_resp->status = KMTL_ERR_GPU;
      return true;
    }
    out_resp->status = KMTL_OK;
    return true;
  }

  if (frame_kind == KMTL_FRAME_VMM_QUIESCE) {
    out_resp->status = w->ops->quiesce_drain(w->backend_ctx, w->quotas.drain_timeout_ms);
    retire_backend_completions(w);
    return true;
  }

  if (frame_kind == KMTL_FRAME_CHECKPOINT || frame_kind == KMTL_FRAME_CHECKPOINT_FD) {
    uint32_t slot_id = (uint32_t)req->arg0;
    uint32_t slot_gen = (uint32_t)(req->arg1 >> 32);
    bool allow_graphics = (req->arg1 & 2ULL) != 0ULL;
    uint64_t drain_ms = (req->handle > 0ULL) ? req->handle : w->quotas.drain_timeout_ms;
    uint64_t max_kmst = kmst_max_blob_limit(w);
    kmst_buf_t blob;
    kmst_buf_init(&blob);
    int32_t save_rc = kmtl_core_kmst_save(w, slot_id, slot_gen, allow_graphics, drain_ms,
                                          max_kmst, &blob);
    if (save_rc != KMTL_OK) {
      kmst_buf_free(&blob);
      out_resp->status = save_rc;
      return true;
    }
    if (frame_kind == KMTL_FRAME_CHECKPOINT_FD) {
      int fd = passed_fd_io ? *passed_fd_io : -1;
      if (fd < 0 || !kmtl_ftruncate_retry(fd, 0) ||
          !kmtl_pwrite_full(fd, blob.data, blob.len, 0ULL)) {
        kmst_buf_free(&blob);
        out_resp->status = KMTL_ERR_IO;
        return true;
      }
      out_resp->status = KMTL_OK;
      out_resp->arg0 = (uint64_t)blob.len;
      out_resp->arg1 = w->handles.next_handle;
      kmst_buf_free(&blob);
      return true;
    }
    out_resp->status = KMTL_OK;
    out_resp->arg0 = (uint64_t)blob.len;
    out_resp->arg1 = w->handles.next_handle;
    (void)set_extra_copy(blob.data, blob.len, out_cap, out_resp, out_extra, out_extra_len);
    kmst_buf_free(&blob);
    return true;
  }

  if (frame_kind == KMTL_FRAME_RESTORE || frame_kind == KMTL_FRAME_RESTORE_FD) {
    uint32_t target_slot = (uint32_t)req->arg0;
    const uint8_t *blob_ptr = in_buf;
    size_t blob_len = (size_t)in_len;
    uint8_t *fd_blob = NULL;
    if (frame_kind == KMTL_FRAME_RESTORE_FD) {
      int fd = passed_fd_io ? *passed_fd_io : -1;
      uint64_t want = req->arg1;
      uint64_t max_kmst = kmst_max_blob_limit(w);
      struct stat rst_st;
      if (fd < 0 || want == 0ULL || want > max_kmst ||
          fstat(fd, &rst_st) != 0 || !S_ISREG(rst_st.st_mode) ||
          rst_st.st_size < 0 || (uint64_t)rst_st.st_size < want) {
        out_resp->status = KMTL_ERR_INVAL;
        return true;
      }
      fd_blob = (uint8_t *)malloc((size_t)want);
      if (!fd_blob || !kmtl_pread_full(fd, fd_blob, (size_t)want, 0ULL)) {
        free(fd_blob);
        out_resp->status = KMTL_ERR_IO;
        return true;
      }
      blob_ptr = fd_blob;
      blob_len = (size_t)want;
    }
    char err_msg[256] = {0};
    bool ok = kmtl_core_kmst_restore(w, target_slot, blob_ptr, blob_len, err_msg, sizeof(err_msg));
    free(fd_blob);
    if (!ok) {
      out_resp->status = KMTL_ERR_INVAL;
      if (err_msg[0] != '\0') {
        (void)set_extra_copy(err_msg, strlen(err_msg), out_cap, out_resp, out_extra,
                             out_extra_len);
      }
      return true;
    }
    out_resp->status = KMTL_OK;
    out_resp->arg0 = kmtl_core_count_live_objects(w);
    return true;
  }

  if (frame_kind != KMTL_FRAME_GUEST_RPC && frame_kind != KMTL_FRAME_GUEST_RPC_PREFLUSHED &&
      frame_kind != KMTL_FRAME_GUEST_RPC_FD) {
    out_resp->status = KMTL_ERR_UNSUPP;
    return true;
  }

  if (req->magic != KMTL_MAGIC || req->version != KMTL_PROTO_VERSION) {
    out_resp->status = KMTL_ERR_INVAL;
    return true;
  }

  bool rpc_captured = false;
  if (w->capture_enabled && kmtl_capture_is_active(&w->capture) &&
      req->opcode != KMTL_OP_COMMIT_COMMAND_BUFFER) {
    rpc_captured = kmtl_capture_write_rpc(&w->capture, frame_kind, req, in_buf, in_len, out_cap);
  }

  switch (req->opcode) {
  case KMTL_OP_GET_DEVICE_INFO: {
    struct kmtl_device_info info;
    memset(&info, 0, sizeof(info));
    snprintf(info.name, sizeof(info.name), "%s", w->dev_info.device_name);
    info.registry_id = w->dev_info.registry_id;
    info.max_buffer_length = w->dev_info.max_buffer_length;
    info.recommended_max_working_set_size = w->dev_info.recommended_max_working_set_size;
    info.shm_aperture_bytes = w->shm_size;
    info.gpu_family_mask = w->dev_info.gpu_family_mask;
    info.max_threads_per_threadgroup[0] = w->dev_info.max_threads_per_threadgroup[0];
    info.max_threads_per_threadgroup[1] = w->dev_info.max_threads_per_threadgroup[1];
    info.max_threads_per_threadgroup[2] = w->dev_info.max_threads_per_threadgroup[2];
    info.max_threadgroup_memory_length = w->dev_info.max_threadgroup_memory_length;
    info.host_page_size = w->host_page_size;
    info.flags = w->dev_info.feature_flags;
    info.dmabuf_guard_bytes = w->dev_info.dmabuf_tail_guard_bytes;
    out_resp->status = KMTL_OK;
    (void)set_extra_copy(&info, sizeof(info), out_cap, out_resp, out_extra, out_extra_len);
    break;
  }

  case KMTL_OP_CLIENT_OPEN: {
    if (req->client_id == 0u) {
      out_resp->status = KMTL_ERR_INVAL;
      break;
    }
    kmtl_core_client_t *ex = kmtl_core_find_client(w, req->client_id);
    if (ex) {
      ex->client_caps = req->handle;
      out_resp->status = KMTL_OK;
      break;
    }
    if (count_active_clients(w) >= w->quotas.max_clients) {
      out_resp->status = KMTL_ERR_NOSPC;
      break;
    }
    size_t idx = SIZE_MAX;
    for (size_t i = 0u; i < w->clients_cap; i++) {
      if (!w->clients[i].active) { idx = i; break; }
    }
    if (idx == SIZE_MAX) {
      size_t ncap = 0u;
      kmtl_core_client_t *nc = (kmtl_core_client_t *)kmtl_safe_grow_array(
          w->clients, w->clients_cap, 16u, sizeof(*nc), &ncap, true);
      if (!nc) { out_resp->status = KMTL_ERR_NOMEM; break; }
      idx = w->clients_cap;
      w->clients = nc;
      w->clients_cap = ncap;
    }
    memset(&w->clients[idx], 0, sizeof(w->clients[idx]));
    w->clients[idx].active = true;
    w->clients[idx].client_id = req->client_id;
    w->clients[idx].client_caps = req->handle;
    out_resp->status = KMTL_OK;
    break;
  }

  case KMTL_OP_CLIENT_CLOSE: {
    kmtl_core_client_t *c = kmtl_core_find_client(w, req->client_id);
    if (!c) {
      out_resp->status = KMTL_OK;
      break;
    }
    release_client_objects(w, c->client_id);
    if (c->comp_len > 0ULL) {
      kmtl_shm_free(&w->shm_alloc, c->comp_shm_off, c->comp_len);
    }
    memset(c, 0, sizeof(*c));
    out_resp->status = KMTL_OK;
    break;
  }

  case KMTL_OP_GET_COMPLETION_PAGE: {
    kmtl_core_client_t *c = kmtl_core_find_client(w, req->client_id);
    if (!c) { out_resp->status = KMTL_ERR_NOENT; break; }
    if (c->comp_len == 0ULL) {
      uint64_t comp_len = align_up_u64(
          (uint64_t)KMTL_MAX_COMPLETION_SLOTS * KMTL_COMPLETION_SLOT_SIZE, w->host_page_size);
      uint64_t comp_off = 0ULL;
      if (comp_len == 0ULL) {
        out_resp->status = KMTL_ERR_NOSPC;
        break;
      }
      if (!kmtl_shm_alloc(&w->shm_alloc, comp_len, &comp_off)) {
        if (w->deferred_shm_count > 0u) {
          (void)w->ops->quiesce_drain(w->backend_ctx, w->quotas.drain_timeout_ms);
          retire_backend_completions(w);
        }
        if (!kmtl_shm_alloc(&w->shm_alloc, comp_len, &comp_off)) {
          out_resp->status = KMTL_ERR_NOSPC;
          break;
        }
      }
      memset(w->shm_base + comp_off, 0, (size_t)comp_len);
      c->comp_shm_off = comp_off;
      c->comp_len = comp_len;
      c->comp_slot_count = KMTL_MAX_COMPLETION_SLOTS;
    }
    out_resp->status = KMTL_OK;
    out_resp->handle = c->comp_slot_count;
    out_resp->arg0 = c->comp_shm_off;
    out_resp->arg1 = c->comp_len;
    break;
  }

  case KMTL_OP_CREATE_BUFFER: {
    kmtl_core_client_t *c = kmtl_core_find_client(w, req->client_id);
    if (!c) { out_resp->status = KMTL_ERR_NOENT; break; }
    if (count_client_buffers(w, req->client_id) >= w->quotas.max_buffers_per_client) {
      out_resp->status = KMTL_ERR_NOSPC;
      break;
    }
    uint64_t req_len = req->arg0;
    uint64_t opts = req->arg1;
    if (req_len == 0ULL || req_len > w->dev_info.max_buffer_length) {
      out_resp->status = KMTL_ERR_INVAL;
      break;
    }
    uint32_t smode =
        (uint32_t)((opts & KMTL_RESOURCE_STORAGE_MODE_MASK) >> KMTL_RESOURCE_STORAGE_MODE_SHIFT);
    bool is_private = (smode == KMTL_STORAGE_MODE_PRIVATE || smode == KMTL_STORAGE_MODE_MEMORYLESS);
    uint64_t aligned = align_up_u64(req_len, w->host_page_size);
    if (aligned == 0ULL) { out_resp->status = KMTL_ERR_INVAL; break; }

    uint64_t shm_off = KMTL_SHM_OFFSET_NONE;
    uint64_t shm_len = 0ULL;
    if (is_private) {
      if (aligned > w->quotas.max_vram_bytes ||
          w->vram_bytes_live > w->quotas.max_vram_bytes - aligned) {
        out_resp->status = KMTL_ERR_NOMEM;
        break;
      }
    } else {
      shm_len = align_up_u64(aligned, w->host_page_size);
      if (shm_len == 0ULL) {
        out_resp->status = KMTL_ERR_NOSPC;
        break;
      }
      if (!kmtl_shm_alloc(&w->shm_alloc, shm_len, &shm_off)) {
        if (w->deferred_shm_count > 0u) {
          (void)w->ops->quiesce_drain(w->backend_ctx, w->quotas.drain_timeout_ms);
          retire_backend_completions(w);
        }
        if (!kmtl_shm_alloc(&w->shm_alloc, shm_len, &shm_off)) {
          out_resp->status = KMTL_ERR_NOSPC;
          break;
        }
      }
      memset(w->shm_base + shm_off, 0, (size_t)shm_len);
    }

    uint64_t handle = 0ULL;
    if (!kmtl_handle_alloc_next(&w->handles, true, kmtl_core_handle_in_use, w, &handle)) {
      if (!is_private) kmtl_shm_free(&w->shm_alloc, shm_off, shm_len);
      out_resp->status = KMTL_ERR_NOSPC;
      break;
    }
    uint64_t guest_va = 0ULL;
    if (!kmtl_core_va_alloc(w, req_len, &guest_va)) {
      if (!is_private) kmtl_shm_free(&w->shm_alloc, shm_off, shm_len);
      out_resp->status = KMTL_ERR_NOSPC;
      break;
    }

    kmtl_gpu_buf_desc_t bdesc = {
        .handle = handle,
        .client_id = req->client_id,
        .requested_len = req_len,
        .aligned_len = aligned,
        .resource_options = opts,
        .shm_offset = shm_off,
        .shm_len = shm_len,
        .is_private = is_private,
        .is_guest_dmabuf = false,
        .dmabuf_fd = -1,
        .guest_page_offset = 0u,
        .guest_va = guest_va,
    };
    void *backend_buf = NULL;
    int32_t rc = w->ops->buf_create(w->backend_ctx, &bdesc, &backend_buf);
    if (rc != KMTL_OK) {
      if (!is_private) kmtl_shm_free(&w->shm_alloc, shm_off, shm_len);
      out_resp->status = rc;
      break;
    }

    size_t idx = SIZE_MAX;
    for (size_t i = 0u; i < w->buffers_cap; i++) {
      if (!w->buffers[i].active) { idx = i; break; }
    }
    if (idx == SIZE_MAX) {
      size_t ncap = 0u;
      kmtl_core_buffer_t *nb = (kmtl_core_buffer_t *)kmtl_safe_grow_array(
          w->buffers, w->buffers_cap, 32u, sizeof(*nb), &ncap, true);
      if (!nb) {
        w->ops->buf_destroy(w->backend_ctx, backend_buf);
        if (!is_private) kmtl_shm_free(&w->shm_alloc, shm_off, shm_len);
        out_resp->status = KMTL_ERR_NOMEM;
        break;
      }
      idx = w->buffers_cap;
      w->buffers = nb;
      w->buffers_cap = ncap;
    }
    w->buffers[idx] = (kmtl_core_buffer_t){
        .active = true,
        .handle = handle,
        .client_id = req->client_id,
        .resource_options = opts,
        .shm_offset = shm_off,
        .shm_len = shm_len,
        .aligned_len = aligned,
        .requested_len = req_len,
        .guest_va = guest_va,
        .gpu_write_gen = 1ULL,
        .is_private = is_private,
        .backend_buf = backend_buf,
    };
    if (is_private) w->vram_bytes_live += aligned;
    w->core_stats.buffers_created++;
    out_resp->status = KMTL_OK;
    out_resp->handle = handle;
    out_resp->arg0 = shm_off;
    out_resp->arg1 = aligned;
    if ((c->client_caps & KMTL_CLIENT_CAP_GPU_ADDRESS) != 0ULL &&
        out_cap >= sizeof(struct kmtl_gpu_address_resp)) {
      struct kmtl_gpu_address_resp gva = {.guest_va = guest_va, .reserved = 0ULL};
      (void)set_extra_copy(&gva, sizeof(gva), out_cap, out_resp, out_extra, out_extra_len);
    }
    break;
  }

  case KMTL_OP_DESTROY_BUFFER: {
    kmtl_core_buffer_t *b = kmtl_core_find_buffer(w, req->handle, req->client_id);
    if (!b) { out_resp->status = KMTL_ERR_INVALID_HANDLE; break; }
    release_buffer_slot(w, b);
    out_resp->status = KMTL_OK;
    break;
  }

  case KMTL_OP_WRITE_BUFFER: {
    kmtl_core_buffer_t *b = kmtl_core_find_buffer(w, req->handle, req->client_id);
    if (!b) { out_resp->status = KMTL_ERR_INVALID_HANDLE; break; }
    uint64_t off = req->arg0;
    uint64_t len = req->arg1;
    if (len != (uint64_t)in_len || off > b->aligned_len || len > b->aligned_len - off) {
      out_resp->status = KMTL_ERR_INVAL;
      break;
    }
    if (len > 0ULL) {
      int32_t rc = w->ops->buf_sync(w->backend_ctx, b->backend_buf, KMTL_SYNC_HOST_TO_GPU, off, len,
                                    (void *)in_buf);
      if (rc != KMTL_OK) { out_resp->status = rc; break; }
      w->core_stats.staging_copy_bytes += len;
      b->gpu_write_gen++;
    }
    out_resp->status = KMTL_OK;
    out_resp->arg0 = len;
    break;
  }

  case KMTL_OP_READ_BUFFER: {
    kmtl_core_buffer_t *b = kmtl_core_find_buffer(w, req->handle, req->client_id);
    if (!b) { out_resp->status = KMTL_ERR_INVALID_HANDLE; break; }
    uint64_t off = req->arg0;
    uint64_t len = req->arg1;
    if (len > (uint64_t)out_cap || off > b->aligned_len || len > b->aligned_len - off) {
      out_resp->status = KMTL_ERR_INVAL;
      break;
    }
    if (len > 0ULL) {
      uint8_t *dst = (uint8_t *)malloc((size_t)len);
      if (!dst) { out_resp->status = KMTL_ERR_NOMEM; break; }
      int32_t rc = w->ops->buf_sync(w->backend_ctx, b->backend_buf, KMTL_SYNC_GPU_TO_HOST, off, len,
                                    dst);
      if (rc != KMTL_OK) {
        free(dst);
        out_resp->status = rc;
        break;
      }
      w->core_stats.staging_copy_bytes += len;
      *out_extra = dst;
      *out_extra_len = (size_t)len;
      out_resp->extra_len = (uint32_t)len;
    }
    out_resp->status = KMTL_OK;
    out_resp->arg0 = len;
    break;
  }

  case KMTL_OP_DIFF_BUFFER:
    kmtl_core_handle_diff_buffer(w, req, in_buf, in_len, out_cap, out_resp, out_extra,
                                 out_extra_len);
    break;

  case KMTL_OP_CREATE_LIBRARY_SOURCE:
  case KMTL_OP_CREATE_LIBRARY_DATA: {
    if (!kmtl_core_find_client(w, req->client_id)) { out_resp->status = KMTL_ERR_NOENT; break; }
    if (count_client_libs(w, req->client_id) >= w->quotas.max_libs_per_client) {
      out_resp->status = KMTL_ERR_NOSPC;
      break;
    }
    if (in_len == 0u || !in_buf) { out_resp->status = KMTL_ERR_INVAL; break; }
    uint32_t kind =
        (req->opcode == KMTL_OP_CREATE_LIBRARY_SOURCE) ? (uint32_t)KMST_LIB_SOURCE
                                                       : (uint32_t)KMST_LIB_DATA;
    if (!kmtl_core_check_lib_quota(w, req->client_id, kind, (size_t)in_len)) {
      out_resp->status = KMTL_ERR_NOSPC;
      break;
    }
    uint64_t handle = 0ULL;
    if (!kmtl_handle_alloc_next(&w->handles, false, kmtl_core_handle_in_use, w, &handle)) {
      out_resp->status = KMTL_ERR_NOSPC;
      break;
    }
    uint8_t sha[KMST_SHA256_LEN];
    kmst_sha256_tagged(kind, in_buf, (size_t)in_len, sha);
    kmtl_core_lib_blob_t *lblob = kmtl_core_lib_blob_create(kind, sha, in_buf, (size_t)in_len);
    if (!lblob) { out_resp->status = KMTL_ERR_NOMEM; break; }

    size_t idx = SIZE_MAX;
    for (size_t i = 0u; i < w->libraries_cap; i++) {
      if (!w->libraries[i].active) { idx = i; break; }
    }
    if (idx == SIZE_MAX) {
      size_t ncap = 0u;
      kmtl_core_library_t *nl = (kmtl_core_library_t *)kmtl_safe_grow_array(
          w->libraries, w->libraries_cap, 16u, sizeof(*nl), &ncap, true);
      if (!nl) { kmtl_core_lib_blob_release(lblob); out_resp->status = KMTL_ERR_NOMEM; break; }
      idx = w->libraries_cap;
      w->libraries = nl;
      w->libraries_cap = ncap;
    }
    memset(&w->libraries[idx], 0, sizeof(w->libraries[idx]));
    w->libraries[idx].active = true;
    w->libraries[idx].handle = handle;
    w->libraries[idx].client_id = req->client_id;
    w->libraries[idx].lib_blob = lblob;
    out_resp->status = KMTL_OK;
    out_resp->handle = handle;
    break;
  }

  case KMTL_OP_DESTROY_LIBRARY: {
    kmtl_core_library_t *l = kmtl_core_find_library(w, req->handle, req->client_id);
    if (!l) { out_resp->status = KMTL_ERR_INVALID_HANDLE; break; }
    kmtl_core_lib_blob_release(l->lib_blob);
    memset(l, 0, sizeof(*l));
    out_resp->status = KMTL_OK;
    break;
  }

  case KMTL_OP_CREATE_FUNCTION: {
    kmtl_core_library_t *l = kmtl_core_find_library(w, req->handle, req->client_id);
    if (!l || !l->lib_blob) { out_resp->status = KMTL_ERR_INVALID_HANDLE; break; }
    if (count_client_fns(w, req->client_id) >= w->quotas.max_fns_per_client) {
      out_resp->status = KMTL_ERR_NOSPC;
      break;
    }
    if (in_len < sizeof(struct kmtl_function_req) || !in_buf) {
      out_resp->status = KMTL_ERR_INVAL;
      break;
    }
    if (!kmtl_core_check_fn_quota(w, req->client_id, (size_t)in_len)) {
      out_resp->status = KMTL_ERR_NOSPC;
      break;
    }
    struct kmtl_function_req fr;
    memcpy(&fr, in_buf, sizeof(fr));
    if (fr.name_len == 0u || fr.name_len > KMTL_CORE_MAX_FN_NAME ||
        sizeof(fr) + (size_t)fr.name_len > (size_t)in_len) {
      out_resp->status = KMTL_ERR_INVAL;
      break;
    }
    char fn_name[KMTL_CORE_MAX_FN_NAME + 1u];
    memcpy(fn_name, in_buf + sizeof(fr), (size_t)fr.name_len);
    fn_name[fr.name_len] = '\0';
    uint32_t fn_type = (l->lib_blob->kind == KMST_LIB_SOURCE)
                           ? kmtl_core_detect_msl_fn_type(l->lib_blob->payload,
                                                          l->lib_blob->payload_len, fn_name)
                           : 3u;
    if (fn_type != 3u && (w->dev_info.feature_flags & KMTL_FEAT_GRAPHICS) == 0u) {
      out_resp->status = KMTL_ERR_UNSUPP;
      break;
    }
    uint64_t handle = 0ULL;
    if (!kmtl_handle_alloc_next(&w->handles, false, kmtl_core_handle_in_use, w, &handle)) {
      out_resp->status = KMTL_ERR_NOSPC;
      break;
    }
    uint8_t *copy = (uint8_t *)malloc((size_t)in_len);
    if (!copy) { out_resp->status = KMTL_ERR_NOMEM; break; }
    memcpy(copy, in_buf, (size_t)in_len);
    kmtl_core_lib_blob_t *retained = kmtl_core_lib_blob_retain(l->lib_blob);
    if (!retained) { free(copy); out_resp->status = KMTL_ERR_NOSPC; break; }

    size_t idx = SIZE_MAX;
    for (size_t i = 0u; i < w->functions_cap; i++) {
      if (!w->functions[i].active) { idx = i; break; }
    }
    if (idx == SIZE_MAX) {
      size_t ncap = 0u;
      kmtl_core_function_t *nf = (kmtl_core_function_t *)kmtl_safe_grow_array(
          w->functions, w->functions_cap, 16u, sizeof(*nf), &ncap, true);
      if (!nf) {
        kmtl_core_lib_blob_release(retained);
        free(copy);
        out_resp->status = KMTL_ERR_NOMEM;
        break;
      }
      idx = w->functions_cap;
      w->functions = nf;
      w->functions_cap = ncap;
    }
    kmtl_core_function_t *fn = &w->functions[idx];
    memset(fn, 0, sizeof(*fn));
    fn->active = true;
    fn->handle = handle;
    fn->client_id = req->client_id;
    fn->lib_handle = l->handle;
    fn->lib_blob = retained;
    memcpy(fn->lib_sha256, retained->sha256, KMST_SHA256_LEN);
    memcpy(fn->name, fn_name, (size_t)fr.name_len + 1u);
    fn->fn_type = fn_type;
    fn->payload = copy;
    fn->payload_len = (size_t)in_len;
    /* Match vk-worker/vk_pipeline.c: SHA-256(u32(0x10) || lib_sha || payload). */
    uint32_t fn_tag = 0x10u;
    kmst_sha256_ctx_t sctx;
    kmst_sha256_init(&sctx);
    kmst_sha256_update(&sctx, &fn_tag, sizeof(fn_tag));
    kmst_sha256_update(&sctx, retained->sha256, KMST_SHA256_LEN);
    kmst_sha256_update(&sctx, copy, (size_t)in_len);
    kmst_sha256_final(&sctx, fn->sha256);

    out_resp->status = KMTL_OK;
    out_resp->handle = handle;
    out_resp->arg0 = (uint64_t)fn->fn_type;
    break;
  }

  case KMTL_OP_DESTROY_FUNCTION: {
    kmtl_core_function_t *fn = kmtl_core_find_function(w, req->handle, req->client_id);
    if (!fn) { out_resp->status = KMTL_ERR_INVALID_HANDLE; break; }
    kmtl_core_lib_blob_release(fn->lib_blob);
    free(fn->payload);
    memset(fn, 0, sizeof(*fn));
    out_resp->status = KMTL_OK;
    break;
  }

  case KMTL_OP_CREATE_COMPUTE_PIPELINE: {
    kmtl_core_function_t *fn = kmtl_core_find_function(w, req->handle, req->client_id);
    if (!fn) { out_resp->status = KMTL_ERR_INVALID_HANDLE; break; }
    if (count_client_psos(w, req->client_id) >= w->quotas.max_psos_per_client) {
      out_resp->status = KMTL_ERR_NOSPC;
      break;
    }
    uint32_t dev_max_tg = w->dev_info.max_threads_per_threadgroup[0];
    if (req->arg0 > (uint64_t)dev_max_tg) {
      out_resp->status = KMTL_ERR_INVAL;
      break;
    }
    uint32_t max_tg = req->arg0 ? (uint32_t)req->arg0 : dev_max_tg;
    uint64_t handle = 0ULL;
    if (!kmtl_handle_alloc_next(&w->handles, false, kmtl_core_handle_in_use, w, &handle)) {
      out_resp->status = KMTL_ERR_NOSPC;
      break;
    }
    kmtl_gpu_pso_desc_t pdesc = {
        .handle = handle,
        .client_id = req->client_id,
        .is_render = false,
        .artifact_format = KMTL_ARTIFACT_NULL,
        .artifact_ptr = fn->payload,
        .artifact_len = fn->payload_len,
        .lib_ptr = fn->lib_blob ? fn->lib_blob->payload : NULL,
        .lib_len = fn->lib_blob ? fn->lib_blob->payload_len : 0u,
        .lib_kind = fn->lib_blob ? fn->lib_blob->kind : 0u,
        .entry_name = fn->name,
        .binding_mask = 0u,
        .readonly_mask = 0u,
        .max_tg = max_tg,
        .pso_flags = req->arg1,
        .render_desc_ptr = NULL,
        .render_desc_len = 0u,
    };
    if (fn->payload_len > 0u && !kmtl_core_check_fn_quota(w, req->client_id, fn->payload_len)) {
      out_resp->status = KMTL_ERR_NOSPC;
      break;
    }
    void *backend_pso = NULL;
    int32_t rc = w->ops->pso_create(w->backend_ctx, &pdesc, &backend_pso);
    if (rc != KMTL_OK) { out_resp->status = rc; break; }

    uint8_t *fn_copy = NULL;
    if (fn->payload_len > 0u) {
      fn_copy = (uint8_t *)malloc(fn->payload_len);
      if (!fn_copy) {
        w->ops->pso_destroy(w->backend_ctx, backend_pso);
        out_resp->status = KMTL_ERR_NOMEM;
        break;
      }
      memcpy(fn_copy, fn->payload, fn->payload_len);
    }
    kmtl_core_lib_blob_t *lblob_ref = fn->lib_blob ? kmtl_core_lib_blob_retain(fn->lib_blob) : NULL;
    if (fn->lib_blob && !lblob_ref) {
      free(fn_copy);
      w->ops->pso_destroy(w->backend_ctx, backend_pso);
      out_resp->status = KMTL_ERR_NOSPC;
      break;
    }

    size_t idx = SIZE_MAX;
    for (size_t i = 0u; i < w->pipelines_cap; i++) {
      if (!w->pipelines[i].active) { idx = i; break; }
    }
    if (idx == SIZE_MAX) {
      size_t ncap = 0u;
      kmtl_core_pipeline_t *np = (kmtl_core_pipeline_t *)kmtl_safe_grow_array(
          w->pipelines, w->pipelines_cap, 16u, sizeof(*np), &ncap, true);
      if (!np) {
        kmtl_core_lib_blob_release(lblob_ref);
        free(fn_copy);
        w->ops->pso_destroy(w->backend_ctx, backend_pso);
        out_resp->status = KMTL_ERR_NOMEM;
        break;
      }
      idx = w->pipelines_cap;
      w->pipelines = np;
      w->pipelines_cap = ncap;
    }
    kmtl_core_pipeline_t *p = &w->pipelines[idx];
    memset(p, 0, sizeof(*p));
    p->active = true;
    p->handle = handle;
    p->client_id = req->client_id;
    p->lib_blob = lblob_ref;
    memcpy(p->fn_sha256, fn->sha256, KMST_SHA256_LEN);
    memcpy(p->lib_sha256, fn->lib_sha256, KMST_SHA256_LEN);
    snprintf(p->fn_name, sizeof(p->fn_name), "%s", fn->name);
    p->fn_payload = fn_copy;
    p->fn_payload_len = fn->payload_len;
    p->max_tg = pdesc.max_tg;
    p->pso_flags = pdesc.pso_flags;
    p->backend_pso = backend_pso;
    uint32_t eff_max_tg = p->max_tg;
    uint32_t exec_width = 32u;
    uint64_t static_tg = 0ULL;
    if (kmtl_gpu_backend_ops_has_pso_info(w->ops)) {
      kmtl_gpu_pso_info_t pinfo;
      memset(&pinfo, 0, sizeof(pinfo));
      if (w->ops->pso_info(w->backend_ctx, p->backend_pso, &pinfo) == KMTL_OK) {
        if (pinfo.thread_execution_width > 0u) exec_width = pinfo.thread_execution_width;
        if (pinfo.max_total_threads_per_threadgroup > 0u &&
            pinfo.max_total_threads_per_threadgroup < eff_max_tg) {
          eff_max_tg = pinfo.max_total_threads_per_threadgroup;
        }
        static_tg = (uint64_t)pinfo.static_threadgroup_memory_length;
      }
    }
    p->max_tg = eff_max_tg;
    w->core_stats.psos_created++;
    out_resp->status = KMTL_OK;
    out_resp->handle = handle;
    out_resp->arg0 = ((uint64_t)eff_max_tg & 0xFFFFFFFFULL) | (((uint64_t)exec_width) << 32);
    out_resp->arg1 = static_tg;
    break;
  }

  case KMTL_OP_DESTROY_PIPELINE: {
    kmtl_core_pipeline_t *p = kmtl_core_find_pipeline(w, req->handle, req->client_id);
    if (!p) { out_resp->status = KMTL_ERR_INVALID_HANDLE; break; }
    if (p->backend_pso) w->ops->pso_destroy(w->backend_ctx, p->backend_pso);
    kmtl_core_lib_blob_release(p->lib_blob);
    free(p->fn_payload);
    w->core_stats.psos_destroyed++;
    memset(p, 0, sizeof(*p));
    out_resp->status = KMTL_OK;
    break;
  }

  case KMTL_OP_CREATE_QUEUE: {
    kmtl_core_client_t *c = kmtl_core_find_client(w, req->client_id);
    if (!c) { out_resp->status = KMTL_ERR_NOENT; break; }
    if (count_client_queues(w, req->client_id) >= w->quotas.max_queues_per_client) {
      out_resp->status = KMTL_ERR_NOSPC;
      break;
    }
    uint64_t handle = 0ULL;
    if (!kmtl_handle_alloc_next(&w->handles, false, kmtl_core_handle_in_use, w, &handle)) {
      out_resp->status = KMTL_ERR_NOSPC;
      break;
    }
    /* Wire ABI: comp_slot_idx is 1-based (0 = no completion slot). */
    uint32_t slot_idx_1based = 0u;
    uint32_t comp_gen = 0u;
    if (c->comp_len > 0ULL && c->comp_slot_count > 0u) {
      for (uint32_t s = 0u; s < c->comp_slot_count && s < KMTL_MAX_COMPLETION_SLOTS; s++) {
        if ((c->comp_used_mask & (1ULL << s)) == 0ULL) {
          c->comp_used_mask |= (1ULL << s);
          uint32_t g = ++c->comp_slot_gen[s];
          if (g == 0u) g = ++c->comp_slot_gen[s];
          slot_idx_1based = s + 1u;
          comp_gen = g;
          break;
        }
      }
    }
    size_t idx = SIZE_MAX;
    for (size_t i = 0u; i < w->queues_cap; i++) {
      if (!w->queues[i].active) { idx = i; break; }
    }
    if (idx == SIZE_MAX) {
      size_t ncap = 0u;
      kmtl_core_queue_t *nq = (kmtl_core_queue_t *)kmtl_safe_grow_array(
          w->queues, w->queues_cap, 16u, sizeof(*nq), &ncap, true);
      if (!nq) {
        if (slot_idx_1based > 0u) c->comp_used_mask &= ~(1ULL << (slot_idx_1based - 1u));
        out_resp->status = KMTL_ERR_NOMEM;
        break;
      }
      idx = w->queues_cap;
      w->queues = nq;
      w->queues_cap = ncap;
    }
    memset(&w->queues[idx], 0, sizeof(w->queues[idx]));
    w->queues[idx].active = true;
    w->queues[idx].handle = handle;
    w->queues[idx].client_id = req->client_id;
    w->queues[idx].comp_slot_idx = slot_idx_1based;
    w->queues[idx].comp_gen = comp_gen;
    if (c->comp_len > 0ULL && slot_idx_1based > 0u && slot_idx_1based <= c->comp_slot_count) {
      void *slot_ptr =
          w->shm_base + c->comp_shm_off + (uint64_t)(slot_idx_1based - 1u) * KMTL_COMPLETION_SLOT_SIZE;
      kmtl_comp_slot_write(slot_ptr, 0ULL, 0ULL, KMTL_OK, comp_gen, 0ULL, 0ULL, 0ULL);
    }
    out_resp->status = KMTL_OK;
    out_resp->handle = handle;
    out_resp->arg0 = slot_idx_1based;
    out_resp->arg1 = comp_gen;
    break;
  }

  case KMTL_OP_DESTROY_QUEUE: {
    kmtl_core_queue_t *q = kmtl_core_find_queue(w, req->handle, req->client_id);
    if (!q) { out_resp->status = KMTL_ERR_INVALID_HANDLE; break; }
    kmtl_core_client_t *c = kmtl_core_find_client(w, req->client_id);
    if (c && q->comp_slot_idx > 0u && q->comp_slot_idx <= KMTL_MAX_COMPLETION_SLOTS) {
      c->comp_used_mask &= ~(1ULL << (q->comp_slot_idx - 1u));
    }
    memset(q, 0, sizeof(*q));
    out_resp->status = KMTL_OK;
    break;
  }

  case KMTL_OP_COMMIT_COMMAND_BUFFER: {
    kmtl_core_queue_t *q = kmtl_core_find_queue(w, req->handle, req->client_id);
    if (!q) { out_resp->status = KMTL_ERR_INVALID_HANDLE; break; }
    kmtl_cmd_lookup_t lk = {
        .ctx = w,
        .client_id = req->client_id,
        .buf_lookup = lookup_buf_cb,
        .tex_lookup = lookup_tex_cb,
        .tex_desc_lookup = lookup_tex_desc_cb,
        .pso_lookup = lookup_pso_cb,
        .sampler_lookup = lookup_samp_cb,
        .ds_lookup = lookup_ds_cb,
        .accel_lookup = lookup_accel_cb,
        .surface_lookup = (w->dev_info.feature_flags & KMTL_FEAT_DISPLAY) ? kmtl_core_surface_validate_present_cb : NULL,
        .tex_info_lookup = kmtl_core_lookup_tex_info_cb,
    };
    kmtl_gpu_hazard_set_t hazards;
    kmtl_gpu_residency_set_t residencies;
    kmtl_hazard_set_init(&hazards);
    kmtl_residency_set_init(&residencies);
    int32_t vrc =
        kmtl_cmd_validate_and_extract_ex(in_buf, (size_t)in_len, &lk, &hazards, &residencies);
    if (vrc != KMTL_OK) {
      kmtl_hazard_set_free(&hazards);
      kmtl_residency_set_free(&residencies);
      out_resp->status = vrc;
      break;
    }

    if (w->capture_enabled && kmtl_capture_is_active(&w->capture)) {
      capture_shared_buffers_for_hazards(w, req->client_id, &hazards);
      rpc_captured = kmtl_capture_write_rpc(&w->capture, frame_kind, req, in_buf, in_len, out_cap);
    }

    uint64_t seq = q->submitted_seq + 1ULL;
    kmtl_core_client_t *c = kmtl_core_find_client(w, req->client_id);
    void *comp_slot_ptr = NULL;
    if (c && c->comp_len > 0ULL && q->comp_slot_idx > 0u &&
        q->comp_slot_idx <= c->comp_slot_count &&
        q->comp_slot_idx <= KMTL_MAX_COMPLETION_SLOTS) {
      uint64_t slot_rel = (uint64_t)(q->comp_slot_idx - 1u) * KMTL_COMPLETION_SLOT_SIZE;
      if (slot_rel + KMTL_COMPLETION_SLOT_SIZE <= c->comp_len &&
          c->comp_shm_off <= w->shm_size &&
          slot_rel + KMTL_COMPLETION_SLOT_SIZE <= w->shm_size - c->comp_shm_off) {
        comp_slot_ptr = w->shm_base + c->comp_shm_off + slot_rel;
      }
    }
    kmtl_gpu_submit_batch_t batch = {
        .queue_handle = q->handle,
        .client_id = q->client_id,
        .seq = seq,
        .commit_flags = req->arg0,
        .cmd_bytes = in_buf,
        .cmd_len = (size_t)in_len,
        .hazards = &hazards,
        .comp_slot_idx = q->comp_slot_idx,
        .comp_gen = q->comp_gen,
        .comp_shm_slot = comp_slot_ptr,
        .submit_flags = (frame_kind == KMTL_FRAME_GUEST_RPC_PREFLUSHED) ? KMTL_SUBMIT_HOST_PREFLUSHED
                                                                       : 0u,
        .residencies = &residencies,
    };
    /* Reserve in-flight tracking entry BEFORE backend submit so tracking never OOMs post-submit. */
    if (!kmtl_core_reserve_inflight_slot(w)) {
      kmtl_hazard_set_free(&hazards);
      kmtl_residency_set_free(&residencies);
      out_resp->status = KMTL_ERR_NOMEM;
      break;
    }
    int32_t src = w->ops->submit_cb(w->backend_ctx, &batch);
    if (src != KMTL_OK) {
      if (src == KMTL_ERR_GPU &&
          w->ops->quiesce_drain(w->backend_ctx, w->quotas.drain_timeout_ms) != KMTL_OK) {
        /* Unquiesced GPU error/timeout may leave DMA active: pin hazard SHM ranges fail-closed. */
        uint64_t pin_ep = ++w->submit_epoch;
        (void)kmtl_core_track_inflight_submit(w, UINT64_MAX, 0u, 0ULL, pin_ep);
        for (size_t i = 0u; i < hazards.count; i++) {
          if (!hazards.entries[i].is_texture) {
            kmtl_core_buffer_t *b =
                kmtl_core_find_buffer(w, hazards.entries[i].resource_handle, req->client_id);
            if (b && pin_ep > b->last_submit_epoch) b->last_submit_epoch = pin_ep;
          }
        }
      }
      retire_backend_completions(w);
      if (q->error_seq == seq) {
        q->last_error = 0;
        q->error_seq = 0ULL;
      }
      kmtl_hazard_set_free(&hazards);
      kmtl_residency_set_free(&residencies);
      out_resp->status = src;
      break;
    }
    q->submitted_seq = seq;
    kmtl_core_release_cb_presents(w, req->client_id, in_buf, (size_t)in_len);
    w->core_stats.queue_submits++;
    uint64_t epoch = ++w->submit_epoch;
    w->last_submit_ns = kmtl_monotonic_ns();
    (void)kmtl_core_track_inflight_submit(w, q->handle, q->client_id, seq, epoch);
    for (size_t i = 0u; i < hazards.count; i++) {
      if (!hazards.entries[i].is_texture) {
        kmtl_core_buffer_t *b =
            kmtl_core_find_buffer(w, hazards.entries[i].resource_handle, req->client_id);
        if (b) {
          if (epoch > b->last_submit_epoch) b->last_submit_epoch = epoch;
          if (hazards.entries[i].is_write) b->gpu_write_gen++;
        }
      }
    }
    retire_backend_completions(w);
    kmtl_hazard_set_free(&hazards);
    kmtl_residency_set_free(&residencies);
    if ((req->arg0 & KMTL_COMMIT_WAIT_COMPLETED) != 0ULL) {
      int32_t drc = KMTL_OK;
      if (q->completed_seq < seq) {
        if (kmtl_gpu_backend_ops_has_wait_seq(w->ops)) {
          drc = w->ops->wait_seq(w->backend_ctx, q->handle, q->client_id, seq,
                                 w->quotas.fence_timeout_ms);
        } else {
          drc = w->ops->quiesce_drain(w->backend_ctx, w->quotas.fence_timeout_ms);
        }
        retire_backend_completions(w);
      }
      if (drc != KMTL_OK) {
        out_resp->status = drc;
        break;
      }
      if (q->last_error != 0) {
        out_resp->status = q->last_error;
        q->last_error = 0;
        q->error_seq = 0ULL;
        break;
      }
      kmtl_core_seq_timing_t t = q->timings[seq & 63u];
      out_resp->status = KMTL_OK;
      out_resp->arg0 = (t.seq == seq) ? t.gpu_start_ns : q->last_start_ns;
      out_resp->arg1 = (t.seq == seq) ? t.gpu_end_ns : q->last_end_ns;
    } else {
      out_resp->status = KMTL_OK;
      out_resp->arg0 = seq;
      out_resp->arg1 = 0ULL;
    }
    break;
  }

  case KMTL_OP_WAIT_QUEUE: {
    kmtl_core_queue_t *q = kmtl_core_find_queue(w, req->handle, req->client_id);
    if (!q) { out_resp->status = KMTL_ERR_INVALID_HANDLE; break; }
    uint64_t target = req->arg0 ? req->arg0 : q->submitted_seq;
    if (target > q->submitted_seq) { out_resp->status = KMTL_ERR_INVAL; break; }
    retire_backend_completions(w);
    int32_t drc = KMTL_OK;
    if (target > 0ULL && q->completed_seq < target) {
      if (kmtl_gpu_backend_ops_has_wait_seq(w->ops)) {
        drc = w->ops->wait_seq(w->backend_ctx, q->handle, q->client_id, target,
                               w->quotas.fence_timeout_ms);
      } else {
        drc = w->ops->quiesce_drain(w->backend_ctx, w->quotas.fence_timeout_ms);
      }
      retire_backend_completions(w);
    }
    if (drc != KMTL_OK) { out_resp->status = drc; break; }
    if (q->last_error != 0) {
      out_resp->status = q->last_error;
      q->last_error = 0;
      q->error_seq = 0ULL;
      break;
    }
    kmtl_core_seq_timing_t t = q->timings[target & 63u];
    out_resp->status = KMTL_OK;
    out_resp->arg0 = (target > 0ULL && t.seq == target) ? t.gpu_start_ns : q->last_start_ns;
    out_resp->arg1 = (target > 0ULL && t.seq == target) ? t.gpu_end_ns : q->last_end_ns;
    break;
  }

  default:
    if (!kmtl_core_worker_dispatch_gfx(w, req, in_buf, in_len, out_cap, out_resp, out_extra,
                                       out_extra_len) &&
        !kmtl_core_worker_dispatch_disp(w, req, in_buf, in_len, out_cap, out_resp, out_extra,
                                        out_extra_len) &&
        !kmtl_core_worker_dispatch_rt(w, frame_kind, req, in_buf, in_len, out_cap, passed_fd_io,
                                      out_resp, out_extra, out_extra_len)) {
      out_resp->status = KMTL_ERR_UNSUPP;
    }
    break;
  }

  if (rpc_captured && w->capture_enabled && kmtl_capture_is_active(&w->capture)) {
    (void)kmtl_capture_write_expect_resp(&w->capture, out_resp);
  }
  return true;
}
