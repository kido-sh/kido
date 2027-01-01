/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_worker_internal.h"
#include "kmtl_core_wire.h"
#ifdef __linux__
#include <sched.h>
#endif

bool read_full(int fd, void *buf, size_t n) {
  return kmtl_read_full(fd, buf, n);
}

bool read_full_incremental(int fd, size_t total_len, uint64_t timeout_ms, uint8_t **out_buf) {
  return kmtl_read_full_incremental(fd, total_len, timeout_ms, out_buf);
}

bool pread_full(int fd, void *buf, size_t n, uint64_t off) {
  return kmtl_pread_full(fd, buf, n, off);
}

void *safe_grow_array(void *ptr, size_t cur_cap, size_t init_cap, size_t elem_sz,
                      size_t *out_ncap, bool zero_tail) {
  return kmtl_safe_grow_array(ptr, cur_cap, init_cap, elem_sz, out_ncap, zero_tail);
}


bool handle_in_use(const worker_t *w, uint64_t h) {
  if (h == 0u) return true;
  for (size_t i = 0; i < w->buffers_cap; i++)
    if (w->buffers[i].active && w->buffers[i].handle == h) return true;
  for (size_t i = 0; i < w->libraries_cap; i++)
    if (w->libraries[i].active && w->libraries[i].handle == h) return true;
  for (size_t i = 0; i < w->functions_cap; i++)
    if (w->functions[i].active && w->functions[i].handle == h) return true;
  for (size_t i = 0; i < w->pipelines_cap; i++)
    if (w->pipelines[i].active && w->pipelines[i].handle == h) return true;
  for (size_t i = 0; i < w->queues_cap; i++)
    if (w->queues[i].active && w->queues[i].handle == h) return true;
  for (size_t i = 0; i < w->textures_cap; i++)
    if (w->textures[i].active && w->textures[i].handle == h) return true;
  for (size_t i = 0; i < w->samplers_cap; i++)
    if (w->samplers[i].active && w->samplers[i].handle == h) return true;
  for (size_t i = 0; i < w->depth_stencils_cap; i++)
    if (w->depth_stencils[i].active && w->depth_stencils[i].handle == h) return true;
  for (size_t i = 0; i < w->render_pipelines_cap; i++)
    if (w->render_pipelines[i].active && w->render_pipelines[i].handle == h) return true;
  for (size_t i = 0; i < w->accel_structs_cap; i++)
    if (w->accel_structs[i].active && w->accel_structs[i].handle == h) return true;
  for (size_t i = 0; i < w->events_cap; i++)
    if (w->events[i].active && w->events[i].handle == h) return true;
  if (w->surfaces_init && kmtl_surface_find((kmtl_surface_table_t *)&w->surfaces, h, 0u) != NULL) {
    return true;
  }
  return false;
}

bool alloc_handle(worker_t *w, bool require_buf_tag_safe, uint64_t *out_handle) {
  if (!w || !out_handle) return false;
  const uint64_t buf_limit = (uint64_t)(KMTL_PTR_TAG_BYTES - 1u);
  const uint64_t gen_limit = UINT64_MAX - 2ULL;
  if (w->next_handle == 0ULL) w->next_handle = 1ULL;
  if (w->next_buf_handle == 0ULL) w->next_buf_handle = 1ULL;

  if (!require_buf_tag_safe) {
    if (!w->handles_wrapped && w->next_handle <= gen_limit) {
      uint64_t cand = w->next_handle;
      w->next_handle = (cand >= gen_limit) ? 1ULL : (cand + 1ULL);
      if (w->next_handle == 1ULL) w->handles_wrapped = true;
      *out_handle = cand;
      return true;
    }
    for (uint32_t probe = 0; probe < 4096u; probe++) {
      uint64_t cand = w->next_handle;
      if (cand == 0ULL || cand > gen_limit) {
        cand = 1ULL;
        w->handles_wrapped = true;
      }
      w->next_handle = (cand >= gen_limit) ? 1ULL : (cand + 1ULL);
      if (w->next_handle == 1ULL) w->handles_wrapped = true;
      if (!handle_in_use(w, cand)) {
        *out_handle = cand;
        return true;
      }
    }
    return false;
  }

  /* Buffer handles must stay strictly below KMTL_PTR_TAG_BYTES (0x80000000). */
  if (!w->handles_wrapped && w->next_handle <= buf_limit) {
    uint64_t cand = w->next_handle;
    w->next_handle = cand + 1ULL;
    w->next_buf_handle = (cand < buf_limit) ? (cand + 1ULL) : 1ULL;
    *out_handle = cand;
    return true;
  }
  for (uint32_t probe = 0; probe < 4096u; probe++) {
    uint64_t cand = w->next_buf_handle;
    if (cand == 0ULL || cand > buf_limit) cand = 1ULL;
    w->next_buf_handle = (cand >= buf_limit) ? 1ULL : (cand + 1ULL);
    if (!handle_in_use(w, cand)) {
      if (w->next_handle <= cand && cand < gen_limit) w->next_handle = cand + 1ULL;
      *out_handle = cand;
      return true;
    }
  }
  return false;
}

bool write_full(int fd, const void *buf, size_t n) {
  return kmtl_write_full(fd, buf, n);
}

bool pwrite_full(int fd, const void *buf, size_t n, uint64_t off) {
  return kmtl_pwrite_full(fd, buf, n, off);
}

bool ftruncate_retry(int fd, off_t len) {
  return kmtl_ftruncate_retry(fd, len);
}

bool send_resp(int fd, struct kmtl_resp_hdr resp, const void *extra, uint32_t extra_len, uint32_t out_cap) {
  if (extra_len > out_cap) extra_len = out_cap;
  if (extra_len > KMTL_MAX_OUT_PAYLOAD) extra_len = KMTL_MAX_OUT_PAYLOAD;
  resp.extra_len = extra ? extra_len : 0u;
  return kmtl_send_resp_frame(fd, &resp, extra, resp.extra_len);
}

bool send_vmm_blob_resp(int fd, struct kmtl_resp_hdr resp, const void *extra, uint32_t extra_len,
                        uint32_t out_cap) {
  uint32_t max_len = (out_cap > 0u && out_cap < KMTL_MAX_IN_PAYLOAD) ? out_cap : KMTL_MAX_IN_PAYLOAD;
  if (extra_len > max_len) {
    struct kmtl_resp_hdr err = {0};
    err.status = KMTL_ERR_NOMEM;
    return kmtl_send_resp_frame(fd, &err, NULL, 0u);
  }
  resp.extra_len = extra ? extra_len : 0u;
  return kmtl_send_resp_frame(fd, &resp, extra, resp.extra_len);
}

bool send_err(int fd, int32_t status, const char *msg, uint32_t out_cap) {
  struct kmtl_resp_hdr resp;
  memset(&resp, 0, sizeof(resp));
  resp.status = status;
  uint32_t len = msg ? (uint32_t)strlen(msg) : 0;
  return send_resp(fd, resp, msg, len, out_cap);
}


vk_client_t *alloc_client_slot(worker_t *w, uint32_t cid, bool *out_quota_hit) {
  if (out_quota_hit) *out_quota_hit = false;
  if (w->max_clients > 0 && w->active_clients >= w->max_clients) {
    if (out_quota_hit) *out_quota_hit = true;
    return NULL;
  }
  size_t idx = w->clients_cap;
  for (size_t i = 0; i < w->clients_cap; i++) {
    if (!w->clients[i].active) {
      idx = i;
      break;
    }
  }
  if (idx == w->clients_cap) {
    if (w->clients_cap > SIZE_MAX / 2u) return NULL;
    size_t ncap = w->clients_cap ? w->clients_cap * 2u : 32u;
    if (ncap > SIZE_MAX / sizeof(*w->clients)) return NULL;
    vk_client_t *nc = realloc(w->clients, ncap * sizeof(*nc));
    if (!nc) return NULL;
    memset(nc + w->clients_cap, 0, (ncap - w->clients_cap) * sizeof(*nc));
    w->clients = nc;
    w->clients_cap = ncap;
  }
  vk_client_t *c = &w->clients[idx];
  memset(c, 0, sizeof(*c));
  c->active = true;
  c->client_id = cid;
  w->active_clients++;
  return c;
}


vk_client_t *find_client(worker_t *w, uint32_t cid) {
  if (cid == 0) return NULL;
  for (size_t i = 0; i < w->clients_cap; i++) {
    if (w->clients[i].active && w->clients[i].client_id == cid) return &w->clients[i];
  }
  return NULL;
}

bool has_client(worker_t *w, uint32_t cid) {
  return find_client(w, cid) != NULL;
}

struct kmtl_queue_completion *queue_comp_slot(worker_t *w, const vk_queue_t *q) {
  if (!w->shm_base || !q || q->comp_slot_idx == 0) return NULL;
  vk_client_t *c = find_client(w, q->client_id);
  if (!c || c->comp_len == 0 || q->comp_slot_idx > c->comp_slot_count) return NULL;
  return ((struct kmtl_queue_completion *)(w->shm_base + c->comp_shm_off)) + (q->comp_slot_idx - 1u);
}

static void release_queue_comp_slot(worker_t *w, vk_queue_t *q, int32_t err_status) {
  if (!q || q->comp_slot_idx == 0) return;
  vk_client_t *c = find_client(w, q->client_id);
  if (c && c->comp_len > 0 && w->shm_base && q->comp_slot_idx <= c->comp_slot_count) {
    uint32_t idx = q->comp_slot_idx - 1u;
    struct kmtl_queue_completion *cslot =
        ((struct kmtl_queue_completion *)(w->shm_base + c->comp_shm_off)) + idx;
    if (err_status != KMTL_OK) {
      __atomic_store_n(&cslot->last_error, err_status, __ATOMIC_RELAXED);
    }
    __atomic_store_n(&cslot->generation, 0u, __ATOMIC_RELEASE);
    if (idx < KMTL_MAX_COMPLETION_SLOTS) {
      c->comp_used_mask &= ~(1ULL << idx);
    }
  }
  q->comp_slot_idx = 0;
  q->comp_gen = 0;
  q->published_seq = 0;
}

static void release_client_comp_page(worker_t *w, vk_client_t *c) {
  if (!c || c->comp_len == 0) return;
  if (w->shm_base && c->comp_shm_off <= w->shm_size && c->comp_len <= w->shm_size - c->comp_shm_off) {
    struct kmtl_queue_completion *slots = (struct kmtl_queue_completion *)(w->shm_base + c->comp_shm_off);
    for (uint32_t i = 0; i < c->comp_slot_count; i++) {
      __atomic_store_n(&slots[i].last_error, KMTL_ERR_IO, __ATOMIC_RELAXED);
      __atomic_store_n(&slots[i].generation, 0u, __ATOMIC_RELEASE);
    }
  }
  kmtl_shm_free(&w->shm_alloc, c->comp_shm_off, c->comp_len);
  if (w->used_bytes >= c->comp_len) w->used_bytes -= c->comp_len;
  else w->used_bytes = 0;
  c->comp_shm_off = 0;
  c->comp_len = 0;
  c->comp_slot_count = 0;
  c->comp_used_mask = 0;
  memset(c->comp_slot_gen, 0, sizeof(c->comp_slot_gen));
}

void publish_queue_scheduled(worker_t *w, vk_queue_t *q, uint64_t seq) {
  struct kmtl_queue_completion *cslot = queue_comp_slot(w, q);
  if (!cslot || seq == 0) return;
  uint64_t prev = __atomic_load_n(&cslot->scheduled_seq, __ATOMIC_RELAXED);
  if (seq > prev) {
    __atomic_store_n(&cslot->scheduled_seq, seq, __ATOMIC_RELEASE);
  }
}

void publish_queue_completed(worker_t *w, vk_queue_t *q) {
  struct kmtl_queue_completion *cslot = queue_comp_slot(w, q);
  if (!cslot || q->completed_seq <= q->published_seq) return;
  __atomic_store_n(&cslot->gpu_start_ns, q->last_start_ns, __ATOMIC_RELAXED);
  __atomic_store_n(&cslot->gpu_end_ns, q->last_end_ns, __ATOMIC_RELAXED);
  uint64_t prev_sched = __atomic_load_n(&cslot->scheduled_seq, __ATOMIC_RELAXED);
  if (q->completed_seq > prev_sched) {
    __atomic_store_n(&cslot->scheduled_seq, q->completed_seq, __ATOMIC_RELAXED);
  }
  __atomic_store_n(&cslot->completed_seq, q->completed_seq, __ATOMIC_RELEASE);
  q->published_seq = q->completed_seq;
}

void publish_queue_error(worker_t *w, vk_queue_t *q, uint64_t seq, int32_t err_status) {
  struct kmtl_queue_completion *cslot = queue_comp_slot(w, q);
  if (!cslot) return;
  __atomic_store_n(&cslot->last_error, err_status, __ATOMIC_RELAXED);
  uint64_t prev_err_seq = __atomic_load_n(&cslot->error_seq, __ATOMIC_RELAXED);
  if (seq > 0 && (prev_err_seq == 0 || seq < prev_err_seq)) {
    __atomic_store_n(&cslot->error_seq, seq, __ATOMIC_RELAXED);
  }
  uint64_t prev_comp = __atomic_load_n(&cslot->completed_seq, __ATOMIC_RELAXED);
  if (seq > prev_comp) {
    __atomic_store_n(&cslot->completed_seq, seq, __ATOMIC_RELEASE);
  } else {
    __atomic_thread_fence(__ATOMIC_RELEASE);
  }
}

void publish_all_pending_completions(worker_t *w) {
  if (w->deferred_flush_count > 0) return;
  for (size_t i = 0; i < w->queues_cap; i++) {
    vk_queue_t *q = &w->queues[i];
    if (q->active && q->comp_slot_idx > 0 && q->completed_seq > q->published_seq) {
      publish_queue_completed(w, q);
    }
  }
}


static bool close_client(worker_t *w, uint32_t cid, bool already_drained) {
  if (!already_drained) {
    if (!drain_client_inflight(w, cid)) return false;
  }
  if (w->surfaces_init) {
    kmtl_surface_close_client(&w->surfaces, cid, surface_drop_tex_cb, w);
  }
  if (cid == 0u) {
    air_sandbox_kill(w);
  } else {
    air_sandbox_kill_client(w, cid);
  }
  for (size_t i = 0; i < w->queues_cap; i++) {
    if (w->queues[i].active && w->queues[i].client_id == cid) {
      release_queue_comp_slot(w, &w->queues[i], KMTL_ERR_IO);
      memset(&w->queues[i], 0, sizeof(w->queues[i]));
    }
  }
  for (size_t i = 0; i < w->clients_cap; i++) {
    if (w->clients[i].active && w->clients[i].client_id == cid) {
      release_client_comp_page(w, &w->clients[i]);
      client_destroy_ro_const(w, &w->clients[i]);
      memset(&w->clients[i], 0, sizeof(w->clients[i]));
      if (w->active_clients > 0) w->active_clients--;
    }
  }
  for (size_t i = 0; i < w->render_pipelines_cap; i++) {
    if (w->render_pipelines[i].active && w->render_pipelines[i].client_id == cid) {
      destroy_render_pipeline_slot(w, &w->render_pipelines[i]);
    }
  }
  for (size_t i = 0; i < w->accel_structs_cap; i++) {
    if (w->accel_structs[i].active && w->accel_structs[i].client_id == cid) {
      destroy_accel_struct_slot(w, &w->accel_structs[i]);
    }
  }
  for (size_t i = 0; i < w->depth_stencils_cap; i++) {
    if (w->depth_stencils[i].active && w->depth_stencils[i].client_id == cid) {
      destroy_depth_stencil_slot(&w->depth_stencils[i]);
    }
  }
  for (size_t i = 0; i < w->samplers_cap; i++) {
    if (w->samplers[i].active && w->samplers[i].client_id == cid) {
      destroy_sampler_slot(w, &w->samplers[i]);
    }
  }
  for (size_t i = 0; i < w->textures_cap; i++) {
    if (w->textures[i].active && w->textures[i].client_id == cid) {
      destroy_texture_slot(w, &w->textures[i]);
    }
  }
  for (size_t i = 0; i < w->pipelines_cap; i++) {
    if (w->pipelines[i].active && w->pipelines[i].client_id == cid) destroy_pipeline_slot(w, &w->pipelines[i]);
  }
  for (size_t i = 0; i < w->functions_cap; i++) {
    if (w->functions[i].active && w->functions[i].client_id == cid) destroy_function_slot(w, &w->functions[i]);
  }
  for (size_t i = 0; i < w->libraries_cap; i++) {
    if (w->libraries[i].active && w->libraries[i].client_id == cid) destroy_library_slot(w, &w->libraries[i]);
  }
  for (size_t i = 0; i < w->buffers_cap; i++) {
    if (w->buffers[i].active && w->buffers[i].client_id == cid) destroy_buffer_slot(w, &w->buffers[i]);
  }
  for (size_t i = 0; i < w->events_cap; i++) {
    if (w->events[i].active && w->events[i].client_id == cid) {
      memset(&w->events[i], 0, sizeof(w->events[i]));
    }
  }
  for (size_t i = 0; i < w->all_slots_len; i++) {
    if (w->all_slots[i] && !w->all_slots[i]->in_flight &&
        w->all_slots[i]->staging_owner_cid == cid) {
      slot_scrub_staging(w, w->all_slots[i]);
    }
  }
  return true;
}

bool reset_all(worker_t *w) {
  if (w->aux_gpu_fault) {
    if (!w->device || vkDeviceWaitIdle(w->device) != VK_SUCCESS) {
      return false;
    }
    w->aux_gpu_fault = false;
  }
  bool drained = drain_all_inflight(w);
  (void)async_compiler_drain(w, 0ULL, NULL);
  deferred_cb_drop_all(w);
  VkResult idle_res = w->device ? vkDeviceWaitIdle(w->device) : VK_SUCCESS;
  if (idle_res != VK_SUCCESS) {
    if (idle_res == VK_ERROR_DEVICE_LOST && w->seamless.enabled) {
      w->seamless.device_lost = true;
    }
    return false;
  }
  if (!drained) {
    /* GPU is confirmed idle after vkDeviceWaitIdle; safely reclaim orphaned slots. */
    w->slot_head = 0;
    w->slot_tail = 0;
    w->slots_in_flight = 0;
    w->deferred_flush_count = 0;
    w->gpu_dirty_count = 0;
  }
  if (w->device) {
    worker_web_rb_harvest(w, true);
    if (w->kms.enabled) {
      kido_vk_kms_drain(&w->kms, worker_fence_timeout_ns(w));
    }
    if (w->seamless.enabled && !kido_vk_seamless_drain(w)) {
      return false;
    }
    if (w->seamless.enabled) {
      kido_vk_seamless_clear_display_present(w);
    }
    cmd_slot_trim_idle(w, KMTL_INIT_CMD_SLOTS);
  }
  for (size_t i = 0; i < w->clients_cap; i++) {
    if (w->clients[i].active) close_client(w, w->clients[i].client_id, true);
  }
  air_sandbox_kill(w);
  if (w->surfaces_init) {
    kmtl_surface_table_clear(&w->surfaces);
  }
  if (w->iosurfaces.initialized) {
    kido_vk_iosurf_table_clear(&w->iosurfaces, iosurf_drop_backing_cb, w);
  }
  for (size_t i = 0; i < w->events_cap; i++) {
    memset(&w->events[i], 0, sizeof(w->events[i]));
  }
  for (size_t i = 0; i < w->render_pipelines_cap; i++) {
    if (w->render_pipelines[i].active) {
      w->render_pipelines[i].inflight_refs = 0;
      w->render_pipelines[i].async_compile_refs = 0;
      destroy_render_pipeline_slot_now(w, &w->render_pipelines[i]);
    }
  }
  for (size_t i = 0; i < w->accel_structs_cap; i++) {
    if (w->accel_structs[i].active) {
      w->accel_structs[i].inflight_refs = 0u;
      w->accel_structs[i].tlas_refs = 0u;
    }
  }
  for (size_t i = 0; i < w->accel_structs_cap; i++) {
    if (w->accel_structs[i].active) {
      destroy_accel_struct_slot_now(w, &w->accel_structs[i]);
    }
  }
  for (size_t i = 0; i < w->depth_stencils_cap; i++) {
    if (w->depth_stencils[i].active) {
      w->depth_stencils[i].inflight_refs = 0;
      destroy_depth_stencil_slot_now(&w->depth_stencils[i]);
    }
  }
  for (size_t i = 0; i < w->samplers_cap; i++) {
    if (w->samplers[i].active) {
      w->samplers[i].inflight_refs = 0;
      destroy_sampler_slot_now(w, &w->samplers[i]);
    }
  }
  for (size_t i = 0; i < w->textures_cap; i++) {
    if (w->textures[i].active) {
      w->textures[i].inflight_refs = 0;
      destroy_texture_slot_now(w, &w->textures[i]);
    }
  }
  for (size_t i = 0; i < w->pipelines_cap; i++) {
    if (w->pipelines[i].active) {
      w->pipelines[i].inflight_refs = 0;
      w->pipelines[i].async_compile_refs = 0;
      destroy_pipeline_slot_now(w, &w->pipelines[i]);
    }
  }
  for (size_t i = 0; i < w->buffers_cap; i++) {
    if (w->buffers[i].active) {
      w->buffers[i].inflight_refs = 0;
      w->buffers[i].inflight_write_refs = 0;
      w->buffers[i].deferred_refs = 0;
      w->buffers[i].deferred_write_refs = 0;
      destroy_buffer_slot_now(w, &w->buffers[i]);
    }
  }
  for (size_t i = 0; i < w->all_slots_len; i++) {
    slot_scrub_staging(w, w->all_slots[i]);
  }
  w->tex_vram_bytes = 0ULL;
  if (w->seamless.enabled) {
    w->tex_vram_bytes = w->seamless.unorm_mid_alloc_bytes +
                        w->seamless.srgb_mid_alloc_bytes +
                        w->seamless.mask_mid_alloc_bytes +
                        w->seamless.display_snaps[0].alloc_bytes +
                        w->seamless.display_snaps[1].alloc_bytes;
  }
  w->private_buf_vram_bytes = 0ULL;
  w->used_bytes = 0ULL;
  w->next_handle = 1ULL;
  w->next_buf_handle = 1ULL;
  w->handles_wrapped = false;
  return true;
}


ptrdiff_t find_render_pipeline_idx(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return -1;
  uint32_t bkt = kido_handle_cache_bucket(h, cid, 511u);
  uint32_t *ways = w->rpso_idx_cache[bkt];
  for (uint32_t way = 0u; way < 2u; way++) {
    uint32_t ent = ways[way];
    if (ent == 0u) continue;
    size_t idx = (size_t)(ent - 1u);
    if (idx < w->render_pipelines_cap && w->render_pipelines[idx].active &&
        (!w->render_pipelines[idx].pending_destroy || w->recording_deferred_cb) &&
        w->render_pipelines[idx].handle == h && w->render_pipelines[idx].client_id == cid) {
      if (way == 1u) {
        ways[1] = ways[0];
        ways[0] = ent;
      }
      return (ptrdiff_t)idx;
    }
  }
  for (size_t i = 0; i < w->render_pipelines_cap; i++) {
    if (w->render_pipelines[i].active &&
        (!w->render_pipelines[i].pending_destroy || w->recording_deferred_cb) &&
        w->render_pipelines[i].handle == h && w->render_pipelines[i].client_id == cid) {
      if (i < (size_t)(UINT32_MAX - 1u)) {
        ways[1] = ways[0];
        ways[0] = (uint32_t)(i + 1u);
      }
      return (ptrdiff_t)i;
    }
  }
  return -1;
}

vk_render_pipeline_t *find_render_pipeline(worker_t *w, uint64_t h, uint32_t cid) {
  ptrdiff_t idx = find_render_pipeline_idx(w, h, cid);
  return idx >= 0 ? &w->render_pipelines[idx] : NULL;
}


vk_library_t *find_library(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return NULL;
  for (size_t i = 0; i < w->libraries_cap; i++) {
    if (w->libraries[i].active && w->libraries[i].handle == h && w->libraries[i].client_id == cid)
      return &w->libraries[i];
  }
  return NULL;
}

vk_function_t *find_function(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return NULL;
  for (size_t i = 0; i < w->functions_cap; i++) {
    if (w->functions[i].active && w->functions[i].handle == h && w->functions[i].client_id == cid)
      return &w->functions[i];
  }
  return NULL;
}

ptrdiff_t find_pipeline_idx(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return -1;
  uint32_t bkt = kido_handle_cache_bucket(h, cid, 511u);
  uint32_t *ways = w->pso_idx_cache[bkt];
  for (uint32_t way = 0u; way < 2u; way++) {
    uint32_t ent = ways[way];
    if (ent == 0u) continue;
    size_t idx = (size_t)(ent - 1u);
    if (idx < w->pipelines_cap && w->pipelines[idx].active &&
        (!w->pipelines[idx].pending_destroy || w->recording_deferred_cb) &&
        w->pipelines[idx].handle == h && w->pipelines[idx].client_id == cid) {
      if (way == 1u) {
        ways[1] = ways[0];
        ways[0] = ent;
      }
      return (ptrdiff_t)idx;
    }
  }
  for (size_t i = 0; i < w->pipelines_cap; i++) {
    if (w->pipelines[i].active &&
        (!w->pipelines[i].pending_destroy || w->recording_deferred_cb) &&
        w->pipelines[i].handle == h && w->pipelines[i].client_id == cid) {
      if (i < (size_t)(UINT32_MAX - 1u)) {
        ways[1] = ways[0];
        ways[0] = (uint32_t)(i + 1u);
      }
      return (ptrdiff_t)i;
    }
  }
  return -1;
}

vk_pipeline_t *find_pipeline(worker_t *w, uint64_t h, uint32_t cid) {
  ptrdiff_t idx = find_pipeline_idx(w, h, cid);
  return idx >= 0 ? &w->pipelines[idx] : NULL;
}

vk_queue_t *find_queue(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return NULL;
  uint32_t bkt = kido_handle_cache_bucket(h, cid, 63u);
  uint32_t *ways = w->queue_idx_cache[bkt];
  for (uint32_t way = 0u; way < 2u; way++) {
    uint32_t ent = ways[way];
    if (ent == 0u) continue;
    size_t idx = (size_t)(ent - 1u);
    if (idx < w->queues_cap && w->queues[idx].active &&
        w->queues[idx].handle == h && w->queues[idx].client_id == cid) {
      if (way == 1u) {
        ways[1] = ways[0];
        ways[0] = ent;
      }
      return &w->queues[idx];
    }
  }
  for (size_t i = 0; i < w->queues_cap; i++) {
    if (w->queues[i].active && w->queues[i].handle == h && w->queues[i].client_id == cid) {
      if (i < (size_t)(UINT32_MAX - 1u)) {
        ways[1] = ways[0];
        ways[0] = (uint32_t)(i + 1u);
      }
      return &w->queues[i];
    }
  }
  return NULL;
}


size_t count_client_libraries(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->libraries_cap; i++)
    if (w->libraries[i].active && w->libraries[i].client_id == cid) n++;
  return n;
}

size_t count_client_functions(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->functions_cap; i++)
    if (w->functions[i].active && w->functions[i].client_id == cid) n++;
  return n;
}

size_t count_client_pipelines(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->pipelines_cap; i++)
    if (w->pipelines[i].active && w->pipelines[i].client_id == cid) n++;
  return n;
}

size_t count_client_queues(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->queues_cap; i++)
    if (w->queues[i].active && w->queues[i].client_id == cid) n++;
  return n;
}


size_t count_client_render_pipelines(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->render_pipelines_cap; i++)
    if (w->render_pipelines[i].active && w->render_pipelines[i].client_id == cid) n++;
  return n;
}


ptrdiff_t find_accel_struct_idx(const worker_t *w, uint64_t handle, uint32_t client_id) {
  if (!w || handle == 0u) return -1;
  for (size_t i = 0; i < w->accel_structs_cap; i++) {
    if (w->accel_structs[i].active &&
        (!w->accel_structs[i].pending_destroy || w->recording_deferred_cb) &&
        w->accel_structs[i].handle == handle && w->accel_structs[i].client_id == client_id) {
      return (ptrdiff_t)i;
    }
  }
  return -1;
}

size_t count_client_accel_structs(const worker_t *w, uint32_t client_id) {
  size_t c = 0u;
  for (size_t i = 0; i < w->accel_structs_cap; i++) {
    if (w->accel_structs[i].active && !w->accel_structs[i].pending_destroy &&
        w->accel_structs[i].client_id == client_id) {
      c++;
    }
  }
  return c;
}

void release_tlas_blas_refs(worker_t *w, vk_accel_struct_t *tlas) {
  if (!w || !tlas) return;
  size_t *refs = tlas->tlas_blas_idx;
  uint32_t cnt = tlas->tlas_blas_cnt;
  tlas->tlas_blas_idx = NULL;
  tlas->tlas_blas_cnt = 0u;
  for (uint32_t i = 0u; i < cnt; i++) {
    size_t bidx = refs[i];
    if (bidx >= w->accel_structs_cap) continue;
    vk_accel_struct_t *blas = &w->accel_structs[bidx];
    if (blas->tlas_refs > 0u) blas->tlas_refs--;
    if (blas->active && blas->inflight_refs == 0u && blas->tlas_refs == 0u &&
        blas->pending_destroy) {
      destroy_accel_struct_slot_now(w, blas);
    }
  }
  free(refs);
}

void destroy_accel_struct_slot_now(worker_t *w, vk_accel_struct_t *as) {
  if (!w || !as || !as->active) return;
  release_tlas_blas_refs(w, as);
  vk_rt_destroy_accel_struct(w->device, &w->rt_fn, as);
}

void destroy_accel_struct_slot(worker_t *w, vk_accel_struct_t *as) {
  if (!w || !as || !as->active) return;
  if (as->inflight_refs > 0u || as->tlas_refs > 0u) {
    as->pending_destroy = true;
    return;
  }
  destroy_accel_struct_slot_now(w, as);
}


static bool handle_rpc(worker_t *w,
                       uint8_t frame_kind,
                       const struct kmtl_req_hdr *req,
                       const uint8_t *in_payload,
                       uint32_t in_len,
                       uint32_t out_cap,
                       int *passed_fd) {
  w->cur_rpc_client_id =
      (frame_kind == KMTL_FRAME_GUEST_RPC || frame_kind == KMTL_FRAME_GUEST_RPC_FD)
          ? req->client_id
          : 0u;
  if (frame_kind == KMTL_FRAME_VMM_RESET) {
    if (!reset_all(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "GPU reset failed", out_cap);
      return false;
    }
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }
  if (frame_kind == KMTL_FRAME_VMM_QUIESCE) {
    if (!deferred_cb_drain_all(w, false, 0ULL, NULL) || !drain_all_inflight(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "GPU quiesce drain failed", out_cap);
      return false;
    }
    if (w->seamless.enabled && !kido_vk_seamless_drain(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "GPU seamless drain failed", out_cap);
      return false;
    }
    if (w->gpu_dirty_count > 0 && !flush_gpu_dirty_buffers(w, 0u)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "GPU quiesce flush failed", out_cap);
      return false;
    }
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }
  if (frame_kind == KMTL_FRAME_CHECKPOINT) {
    return handle_vmm_checkpoint(w, req, out_cap);
  }
  if (frame_kind == KMTL_FRAME_RESTORE) {
    return handle_vmm_restore(w, req, in_payload, in_len, out_cap);
  }
  if (frame_kind == KMTL_FRAME_CHECKPOINT_FD) {
    return handle_vmm_checkpoint_fd(w, req, out_cap, passed_fd);
  }
  if (frame_kind == KMTL_FRAME_RESTORE_FD) {
    return handle_vmm_restore_fd(w, req, out_cap, passed_fd);
  }
  if (frame_kind != KMTL_FRAME_GUEST_RPC &&
      frame_kind != KMTL_FRAME_GUEST_RPC_PREFLUSHED &&
      frame_kind != KMTL_FRAME_GUEST_RPC_FD) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "unknown frame kind", out_cap);
  }
  if (req->magic != KMTL_MAGIC || req->version != KMTL_PROTO_VERSION) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "bad magic or protocol version", out_cap);
  }
  if (frame_kind == KMTL_FRAME_GUEST_RPC_PREFLUSHED && req->opcode != KMTL_OP_COMMIT_COMMAND_BUFFER) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "preflushed frame only valid for commit", out_cap);
  }
  if (frame_kind == KMTL_FRAME_GUEST_RPC_FD && req->opcode != KMTL_OP_CREATE_BUFFER_GUEST_PAGES) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "fd frame only valid for guest-pages buffer create", out_cap);
  }

  switch (req->opcode) {
  case KMTL_OP_GET_DEVICE_INFO: {
    struct kmtl_device_info info;
    memset(&info, 0, sizeof(info));
    snprintf(info.name, sizeof(info.name), "%.116s (Vulkan)", w->props.deviceName);
    info.registry_id = ((uint64_t)w->props.vendorID << 32) | (uint64_t)w->props.deviceID;
    uint64_t max_buf = vk_max_private_buffer_length(w);
    if (max_buf >= (uint64_t)w->host_page_size) {
      max_buf -= (max_buf % (uint64_t)w->host_page_size);
    }
    if (max_buf == 0ULL) max_buf = w->shm_size;
    info.max_buffer_length = max_buf;
    info.recommended_max_working_set_size =
        (w->max_vram_bytes > w->shm_size) ? w->max_vram_bytes : w->shm_size;
    info.shm_aperture_bytes = w->shm_size;
    uint32_t sg_req = (1u << 0) | (1u << 2) | (1u << 4); /* basic + arithmetic + shuffle */
    info.gpu_family_mask = KMTL_FAM_COMMON1 | KMTL_FAM_COMMON2 | KMTL_FAM_COMMON3;
    if ((w->subgroup_ops & sg_req) == sg_req) {
      info.gpu_family_mask |= KMTL_FAM_METAL3;
    }
    info.max_threads_per_threadgroup[0] = w->props.limits.maxComputeWorkGroupSize[0];
    info.max_threads_per_threadgroup[1] = w->props.limits.maxComputeWorkGroupSize[1];
    info.max_threads_per_threadgroup[2] = w->props.limits.maxComputeWorkGroupSize[2];
    info.max_threadgroup_memory_length = w->props.limits.maxComputeSharedMemorySize;
    info.host_page_size = w->host_page_size;
    bool has_air2 = kido_air2_available();
    bool has_guest_dmabuf = (w->has_dmabuf_ext && w->pfn_get_mem_fd_props != NULL &&
                             getenv("KIDO_VK_NO_DMABUF") == NULL);
    info.flags = KMTL_FEAT_UNIFIED_MEMORY
                 | KMTL_FEAT_SHARED_OVERFLOW
                 | (has_guest_dmabuf ? KMTL_FEAT_GUEST_DMABUF : 0u)
                 | (has_air2 ? KMTL_FEAT_NATIVE_METALLIB : 0u)
                 | ((has_air2 && (w->has_coop_matrix_fp16_8x8 || w->has_coop_matrix_fp32_8x8))
                        ? KMTL_FEAT_SIMDGROUP_MATRIX
                        : 0u)
                 | (w->has_bf16 ? KMTL_FEAT_BFLOAT16 : 0u)
                 | (w->profile.vmm_dma_coherent ? KMTL_FEAT_DMA_COHERENT : 0u)
                 | (w->has_graphics ? (KMTL_FEAT_GRAPHICS | KMTL_FEAT_IOSURFACE) : 0u)
                 | ((w->display.enabled && w->has_graphics) ? KMTL_FEAT_DISPLAY : 0u)
                 | ((has_air2 && w->has_raytracing) ? KMTL_FEAT_RAYTRACING : 0u)
                 | ((w->shm_base && w->shm_size >= KMTL_DARWIN_PAGE_SIZE)
                        ? KMTL_FEAT_COMPLETION_PAGE
                        : 0u);
    info.dmabuf_guard_bytes = w->profile.dmabuf_tail_guard_bytes;
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, &info, (uint32_t)sizeof(info), out_cap);
  }

  case KMTL_OP_GET_COMPLETION_PAGE: {
    vk_client_t *c = find_client(w, req->client_id);
    if (!c) return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
    if (!w->shm_base) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "shared memory unavailable", out_cap);
    if (c->comp_len > 0) {
      struct kmtl_resp_hdr resp = {0};
      resp.status = KMTL_OK;
      resp.handle = c->comp_slot_count;
      resp.arg0 = c->comp_shm_off;
      resp.arg1 = c->comp_len;
      return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
    }
    uint64_t page_len = align_up(w->host_page_size, KMTL_DARWIN_PAGE_SIZE);
    uint32_t max_by_len = (uint32_t)(page_len / sizeof(struct kmtl_queue_completion));
    uint32_t slot_count = max_by_len < KMTL_MAX_COMPLETION_SLOTS ? max_by_len : KMTL_MAX_COMPLETION_SLOTS;
    if (page_len == 0 || slot_count == 0 || page_len > w->shm_size) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "invalid completion page size", out_cap);
    }
    if ((w->used_bytes > w->shm_size - page_len || !vram_budget_allows(w, page_len)) &&
        w->slots_in_flight > 0) {
      if (!drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
    }
    if (w->used_bytes > w->shm_size - page_len || !vram_budget_allows(w, page_len)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "GPU memory quota exhausted", out_cap);
    }
    uint64_t comp_off = 0;
    if (!kmtl_shm_alloc(&w->shm_alloc, page_len, &comp_off)) {
      if (w->slots_in_flight > 0 && !drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
      if (!kmtl_shm_alloc(&w->shm_alloc, page_len, &comp_off)) {
        return send_err(w->sock_fd, KMTL_ERR_NOSPC, "GPU SHM aperture full", out_cap);
      }
    }
    memset(w->shm_base + comp_off, 0, (size_t)page_len);
    w->used_bytes += page_len;
    c->comp_shm_off = comp_off;
    c->comp_len = page_len;
    c->comp_slot_count = slot_count;
    c->comp_used_mask = 0;
    memset(c->comp_slot_gen, 0, sizeof(c->comp_slot_gen));

    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = slot_count;
    resp.arg0 = comp_off;
    resp.arg1 = page_len;
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_CLIENT_OPEN: {
    if (req->client_id == 0) return send_err(w->sock_fd, KMTL_ERR_INVAL, "client_id must be non-zero", out_cap);
    if (has_client(w, req->client_id)) {
      if (!close_client(w, req->client_id, false)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
    }
    bool quota_hit = false;
    vk_client_t *slot = alloc_client_slot(w, req->client_id, &quota_hit);
    if (!slot) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM,
                      quota_hit ? "client limit reached" : "host OOM allocating client slot", out_cap);
    }
    slot->client_caps = req->handle;
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_CLIENT_CLOSE: {
    if (!close_client(w, req->client_id, false)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_CREATE_BUFFER:
    return handle_create_buffer(w, req, out_cap);

  case KMTL_OP_DESTROY_BUFFER:
    return handle_destroy_buffer(w, req, out_cap);

  case KMTL_OP_WRITE_BUFFER:
    return handle_write_buffer(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_READ_BUFFER:
    return handle_read_buffer(w, req, out_cap);

  case KMTL_OP_DIFF_BUFFER:
    return handle_diff_buffer(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_CREATE_BUFFER_GUEST_PAGES:
    return handle_create_buffer_guest_pages(w, req, in_payload, in_len, out_cap, passed_fd);

  case KMTL_OP_CREATE_LIBRARY_SOURCE:
    return handle_create_library_source(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_CREATE_LIBRARY_DATA:
    return handle_create_library_data(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_DESTROY_LIBRARY:
    return handle_destroy_library(w, req, out_cap);

  case KMTL_OP_CREATE_FUNCTION:
    return handle_create_function(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_DESTROY_FUNCTION:
    return handle_destroy_function(w, req, out_cap);

  case KMTL_OP_CREATE_COMPUTE_PIPELINE:
    return handle_create_compute_pipeline(w, req, out_cap);

  case KMTL_OP_DESTROY_PIPELINE:
    return handle_destroy_pipeline(w, req, out_cap);

  case KMTL_OP_CREATE_QUEUE: {
    vk_client_t *c = find_client(w, req->client_id);
    if (!c) return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
    if (w->max_queues_per_client > 0 && count_client_queues(w, req->client_id) >= w->max_queues_per_client) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "queue limit reached", out_cap);
    }
    size_t idx = w->queues_cap;
    for (size_t i = 0; i < w->queues_cap; i++) {
      if (!w->queues[i].active) { idx = i; break; }
    }
    if (idx == w->queues_cap) {
      size_t ncap = 0u;
      vk_queue_t *nq = (vk_queue_t *)safe_grow_array(w->queues, w->queues_cap, 32u, sizeof(*nq), &ncap, true);
      if (!nq) return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
      w->queues = nq;
      w->queues_cap = ncap;
    }
    uint64_t handle = 0u;
    if (!alloc_handle(w, false, &handle)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "queue handle space exhausted", out_cap);
    }
    vk_queue_t *q = &w->queues[idx];
    memset(q, 0, sizeof(*q));
    q->active = true;
    q->handle = handle;
    q->client_id = req->client_id;

    uint32_t comp_slot_idx = 0;
    uint32_t comp_gen = 0;
    if (c->comp_len > 0 && c->comp_slot_count > 0 && w->shm_base) {
      uint64_t free_mask = ~c->comp_used_mask;
      if (free_mask != 0) {
        uint32_t sidx = (uint32_t)__builtin_ctzll(free_mask);
        if (sidx < c->comp_slot_count && sidx < KMTL_MAX_COMPLETION_SLOTS) {
          c->comp_used_mask |= (1ULL << sidx);
          uint32_t gen = ++c->comp_slot_gen[sidx];
          if (gen == 0) gen = ++c->comp_slot_gen[sidx];
          struct kmtl_queue_completion *cslot =
              ((struct kmtl_queue_completion *)(w->shm_base + c->comp_shm_off)) + sidx;
          __atomic_store_n(&cslot->generation, 0u, __ATOMIC_RELEASE);
          __atomic_store_n(&cslot->completed_seq, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->scheduled_seq, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->last_error, KMTL_OK, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->gpu_start_ns, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->gpu_end_ns, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->error_seq, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->generation, gen, __ATOMIC_RELEASE);
          comp_slot_idx = sidx + 1u;
          comp_gen = gen;
          q->comp_slot_idx = comp_slot_idx;
          q->comp_gen = comp_gen;
        }
      }
    }

    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = handle;
    resp.arg0 = comp_slot_idx;
    resp.arg1 = comp_gen;
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_DESTROY_QUEUE: {
    vk_queue_t *q = find_queue(w, req->handle, req->client_id);
    if (!q) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown queue handle", out_cap);
    if (q->completed_seq < q->submitted_seq || (w->deferred_flush_count > 0 && w->slots_in_flight > 0)) {
      if (!retire_up_to_queue_seq(w, q, q->submitted_seq)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "GPU command buffer failed while destroying queue", out_cap);
        return false;
      }
    }
    release_queue_comp_slot(w, q, KMTL_ERR_IO);
    memset(q, 0, sizeof(*q));
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_COMMIT_COMMAND_BUFFER:
    return handle_commit(w, req, in_payload, in_len, out_cap, frame_kind == KMTL_FRAME_GUEST_RPC_PREFLUSHED);

  case KMTL_OP_WAIT_QUEUE: {
    vk_queue_t *q = find_queue(w, req->handle, req->client_id);
    if (!has_client(w, req->client_id) || !q) {
      return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown queue handle", out_cap);
    }
    uint64_t target = req->arg0 ? req->arg0 : q->submitted_seq;
    if (target > q->submitted_seq) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "wait sequence exceeds submitted command buffers", out_cap);
    }
    if ((target > 0 && q->completed_seq < target) || (w->deferred_flush_count > 0 && w->slots_in_flight > 0)) {
      if (!retire_up_to_queue_seq(w, q, target)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "vkWaitForFences failed or timed out", out_cap);
        return false;
      }
    }
    if (!flush_gpu_dirty_buffers(w, req->client_id)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "vkWaitForFences failed or timed out", out_cap);
      return false;
    }
    publish_all_pending_completions(w);
    if (q->last_error != 0) {
      int32_t err = q->last_error;
      q->last_error = 0;
      return send_err(w->sock_fd, err, "asynchronous command buffer execution failed", out_cap);
    }
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    vk_seq_timing_t t = q->timings[target & 63u];
    if (target > 0 && t.seq == target) {
      resp.arg0 = t.gpu_start_ns;
      resp.arg1 = t.gpu_end_ns;
    } else {
      resp.arg0 = q->last_start_ns;
      resp.arg1 = q->last_end_ns;
    }
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_CREATE_TEXTURE:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_create_texture(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_DESTROY_TEXTURE:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_destroy_texture(w, req, out_cap);

  case KMTL_OP_TEXTURE_REPLACE_REGION:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_texture_transfer(w, req, in_payload, in_len, out_cap, true);

  case KMTL_OP_TEXTURE_GET_BYTES:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_texture_transfer(w, req, in_payload, in_len, out_cap, false);

  case KMTL_OP_CREATE_SAMPLER:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_create_sampler(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_DESTROY_SAMPLER:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_destroy_sampler(w, req, out_cap);

  case KMTL_OP_CREATE_DEPTH_STENCIL:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_create_depth_stencil(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_DESTROY_DEPTH_STENCIL:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_destroy_depth_stencil(w, req, out_cap);

  case KMTL_OP_CREATE_RENDER_PIPELINE:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_create_render_pipeline(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_DESTROY_RENDER_PIPELINE:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_destroy_render_pipeline(w, req, out_cap);

  case KMTL_OP_CREATE_SURFACE:
  case KMTL_OP_DESTROY_SURFACE:
  case KMTL_OP_CONFIGURE_SURFACE:
  case KMTL_OP_ACQUIRE_DRAWABLE:
  case KMTL_OP_PRESENT_DRAWABLE:
    return handle_display_rpc(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_EXPORT_IOSURFACE:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "IOSurface export requires graphics", out_cap);
    return handle_export_iosurface(w, req, out_cap);

  case KMTL_OP_IMPORT_IOSURFACE:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "IOSurface import requires graphics", out_cap);
    return handle_import_iosurface(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_GET_ACCEL_BUILD_SIZES: {
    if (!find_client(w, req->client_id)) {
      return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
    }
    if (!w->has_raytracing) {
      return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "hardware raytracing unsupported on this GPU", out_cap);
    }
    if (!in_payload || in_len < sizeof(struct kmtl_accel_build_desc)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "truncated accel build size request", out_cap);
    }
    struct kmtl_accel_build_desc desc;
    memcpy(&desc, in_payload, sizeof(desc));
    const struct kmtl_accel_tri_geom *geoms = NULL;
    struct kmtl_accel_tri_geom geom_copy[KMTL_MAX_AS_GEOMETRIES];
    if (desc.kind == KMTL_AS_KIND_BOTTOM) {
      if (desc.geometry_count == 0u || desc.geometry_count > KMTL_MAX_AS_GEOMETRIES ||
          in_len - sizeof(desc) < (size_t)desc.geometry_count * sizeof(struct kmtl_accel_tri_geom)) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid BLAS geometry array", out_cap);
      }
      memcpy(geom_copy, in_payload + sizeof(desc),
             (size_t)desc.geometry_count * sizeof(struct kmtl_accel_tri_geom));
      geoms = geom_copy;
    }
    struct kmtl_accel_sizes out_sizes;
    if (!vk_rt_get_build_sizes(w->device, &w->rt_fn, &w->rt_limits, &desc, geoms, &out_sizes)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "failed to compute accel struct build sizes", out_cap);
    }
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, &out_sizes, (uint32_t)sizeof(out_sizes), out_cap);
  }

  case KMTL_OP_CREATE_ACCEL_STRUCT: {
    if (!find_client(w, req->client_id)) {
      return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
    }
    if (!w->has_raytracing) {
      return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "hardware raytracing unsupported on this GPU", out_cap);
    }
    if (!poll_retire_completed(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
    if (count_client_accel_structs(w, req->client_id) >= KMTL_MAX_ACCEL_STRUCTS_PER_CLIENT) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "acceleration structure limit reached", out_cap);
    }
    uint64_t req_size = req->arg0;
    uint32_t kind = (uint32_t)req->arg1;
    if (req_size == 0u || kind > KMTL_AS_KIND_GENERIC) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid accel struct size or kind", out_cap);
    }
    if (!vram_budget_allows(w, req_size)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "GPU VRAM budget exhausted", out_cap);
    }
    vk_accel_struct_t as_tmp;
    if (!vk_rt_create_accel_struct(w->device, &w->mem_props, &w->rt_fn, req_size, kind, &as_tmp)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed to allocate acceleration structure", out_cap);
    }
    uint64_t handle = 0u;
    if (!alloc_handle(w, false, &handle)) {
      vk_rt_destroy_accel_struct(w->device, &w->rt_fn, &as_tmp);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "handle space exhausted", out_cap);
    }
    as_tmp.handle = handle;
    as_tmp.client_id = req->client_id;

    size_t idx = w->accel_structs_cap;
    for (size_t i = 0; i < w->accel_structs_cap; i++) {
      if (!w->accel_structs[i].active) { idx = i; break; }
    }
    if (idx == w->accel_structs_cap) {
      size_t ncap = 0u;
      vk_accel_struct_t *na = (vk_accel_struct_t *)safe_grow_array(
          w->accel_structs, w->accel_structs_cap, 32u, sizeof(*na), &ncap, true);
      if (!na) {
        vk_rt_destroy_accel_struct(w->device, &w->rt_fn, &as_tmp);
        return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
      }
      w->accel_structs = na;
      w->accel_structs_cap = ncap;
    }
    w->accel_structs[idx] = as_tmp;
    struct kmtl_resp_hdr resp = {0};
    resp.handle = handle;
    resp.arg0 = as_tmp.dev_addr;
    resp.arg1 = as_tmp.size;
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_DESTROY_ACCEL_STRUCT: {
    if (!find_client(w, req->client_id)) {
      return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
    }
    if (!w->has_raytracing) {
      return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "hardware raytracing unsupported on this GPU", out_cap);
    }
    ptrdiff_t idx = find_accel_struct_idx(w, req->handle, req->client_id);
    if (idx < 0) {
      return send_err(w->sock_fd, KMTL_ERR_INVALID_HANDLE, "unknown acceleration structure handle", out_cap);
    }
    destroy_accel_struct_slot(w, &w->accel_structs[idx]);
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  default:
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "unsupported opcode", out_cap);
  }
}


uint8_t *mmap_aligned_shm(int fd, uint64_t bytes, uint64_t align) {
  if (align > 4096u && (align & (align - 1u)) == 0 && bytes <= SIZE_MAX - align) {
    size_t reserve = (size_t)bytes + (size_t)align;
    void *raw = mmap(NULL, reserve, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw != MAP_FAILED) {
      uintptr_t base = ((uintptr_t)raw + (uintptr_t)(align - 1u)) & ~(uintptr_t)(align - 1u);
      void *mapped = mmap((void *)base, (size_t)bytes, PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_FIXED, fd, 0);
      if (mapped != MAP_FAILED) {
        size_t head = (size_t)(base - (uintptr_t)raw);
        if (head > 0) munmap(raw, head);
        size_t tail = reserve - head - (size_t)bytes;
        if (tail > 0) munmap((uint8_t *)mapped + bytes, tail);
        (void)madvise(mapped, (size_t)bytes, MADV_NOHUGEPAGE);
        return (uint8_t *)mapped;
      }
      munmap(raw, reserve);
    }
  }
  void *p = mmap(NULL, (size_t)bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (p == MAP_FAILED) return NULL;
  (void)madvise(p, (size_t)bytes, MADV_NOHUGEPAGE);
  return (uint8_t *)p;
}


void init_worker_default_quotas(worker_t *w) {
  w->max_inflight_cmds = KMTL_DEF_MAX_INFLIGHT_CMDS;
  w->max_clients = KMTL_DEF_MAX_CLIENTS;
  w->max_buffers_per_client = KMTL_DEF_MAX_BUFFERS_PER_CLIENT;
  w->max_libs_per_client = KMTL_DEF_MAX_LIBS_PER_CLIENT;
  w->max_fns_per_client = KMTL_DEF_MAX_FNS_PER_CLIENT;
  w->max_psos_per_client = KMTL_DEF_MAX_PSOS_PER_CLIENT;
  w->max_queues_per_client = KMTL_DEF_MAX_QUEUES_PER_CLIENT;
  w->max_textures_per_client = KMTL_DEF_MAX_TEXTURES_PER_CLIENT;
  w->max_samplers_per_client = KMTL_DEF_MAX_SAMPLERS_PER_CLIENT;
  w->max_ds_per_client = KMTL_DEF_MAX_DS_PER_CLIENT;
  w->max_rpsos_per_client = KMTL_DEF_MAX_RPSOS_PER_CLIENT;
  w->max_pso_specs = KMTL_DEF_MAX_PSO_SPECS;
  w->max_rpc_bytes = KMTL_DEF_MAX_RPC_BYTES;
  w->max_shm_bytes = KMTL_DEF_MAX_SHM_BYTES;
  w->max_vram_bytes = KMTL_DEF_MAX_VRAM_BYTES;
  w->drain_timeout_ms = KMTL_DEF_DRAIN_MS;
  w->fence_timeout_ms = KMTL_DEF_FENCE_MS;
  w->compile_timeout_ms = KMTL_DEF_COMPILE_MS;
}


size_t kido_select_fast_cpus(const uint32_t *cpu_ids,
                             const uint64_t *caps,
                             size_t n,
                             uint32_t *out_fast,
                             size_t out_cap) {
  if (!cpu_ids || !caps || !out_fast || n < 2u || out_cap == 0u) return 0u;
  uint64_t max_cap = 0ULL;
  uint64_t min_cap = UINT64_MAX;
  for (size_t i = 0u; i < n; i++) {
    if (caps[i] == 0ULL) return 0u;
    if (caps[i] > max_cap) max_cap = caps[i];
    if (caps[i] < min_cap) min_cap = caps[i];
  }
  /* Only narrow affinity when the allowed set spans a genuine (>25%) capacity spread. */
  if (max_cap == 0ULL || min_cap == UINT64_MAX ||
      (__uint128_t)max_cap * 4u <= (__uint128_t)min_cap * 5u) {
    return 0u;
  }
  size_t nf = 0u;
  for (size_t i = 0u; i < n; i++) {
    if ((__uint128_t)caps[i] * 10u >= (__uint128_t)max_cap * 9u) {
      if (nf < out_cap) out_fast[nf] = cpu_ids[i];
      nf++;
    }
  }
  if (nf == 0u || nf >= n || nf > out_cap) return 0u;
  return nf;
}

#ifdef __linux__
static uint64_t read_sysfs_u64(const char *path) {
  FILE *f = fopen(path, "r");
  if (!f) return 0ULL;
  unsigned long long v = 0ULL;
  int ok = fscanf(f, "%llu", &v);
  fclose(f);
  return (ok == 1) ? (uint64_t)v : 0ULL;
}

static void pin_main_thread_to_fast_allowed_cpus(worker_t *w) {
  if (!w) return;
  cpu_set_t orig;
  CPU_ZERO(&orig);
  if (sched_getaffinity(0, sizeof(orig), &orig) != 0) return;
  w->orig_cpu_mask = orig;
  w->has_orig_cpu_mask = true;

  uint32_t ids[256];
  uint64_t caps[256];
  size_t n = 0u;
  for (int c = 0; c < CPU_SETSIZE; c++) {
    if (!CPU_ISSET(c, &orig)) continue;
    if (n >= 256u) return;
    ids[n++] = (uint32_t)c;
  }
  if (n < 2u) return;

  bool all_have_capacity = true;
  for (size_t i = 0u; i < n; i++) {
    char path[128];
    snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%u/cpu_capacity", ids[i]);
    caps[i] = read_sysfs_u64(path);
    if (caps[i] == 0ULL) all_have_capacity = false;
  }
  if (!all_have_capacity) {
    for (size_t i = 0u; i < n; i++) {
      char path[128];
      snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%u/cpufreq/cpuinfo_max_freq",
               ids[i]);
      caps[i] = read_sysfs_u64(path);
      if (caps[i] == 0ULL) return;
    }
  }

  uint32_t fast_ids[256];
  size_t nf = kido_select_fast_cpus(ids, caps, n, fast_ids, 256u);
  if (nf == 0u) return;

  cpu_set_t fast_mask;
  cpu_set_t bg_mask = orig;
  CPU_ZERO(&fast_mask);
  for (size_t i = 0u; i < nf; i++) {
    CPU_SET((int)fast_ids[i], &fast_mask);
    CPU_CLR((int)fast_ids[i], &bg_mask);
  }
  if (pthread_setaffinity_np(pthread_self(), sizeof(fast_mask), &fast_mask) == 0) {
    if (w->async_compiler.initialized && CPU_COUNT(&bg_mask) > 0) {
      (void)pthread_setaffinity_np(w->async_compiler.thread, sizeof(bg_mask), &bg_mask);
    }
    fprintf(stderr, "kido-vk-worker: pinned main thread to fast allowed CPUs (%zu/%zu)\n", nf, n);
  }
}
#else
static void pin_main_thread_to_fast_allowed_cpus(worker_t *w) {
  (void)w;
}
#endif

static bool wait_for_rpc_or_retire(worker_t *w) {
  while (w->slots_in_flight > 0 || w->deferred_cb_len > 0u || async_compiler_has_pending(w)) {
    if (w->seamless.enabled && kido_vk_seamless_stop_requested()) return false;
    if (!poll_retire_completed(w)) return false;
    if (w->kms.enabled) kido_vk_kms_poll_events(&w->kms);
    if (w->seamless.enabled) kido_vk_seamless_service_nonblock(w);
    bool has_compile = async_compiler_has_pending(w);
    if (w->slots_in_flight == 0 && w->deferred_cb_len == 0u && !has_compile) break;

    enum {
      WORKER_WAIT_POLL_FDS = 3u
      + KIDO_SEAMLESS_MAX_POLL_FDS
    };
    struct pollfd pfds[WORKER_WAIT_POLL_FDS];
    nfds_t nfds = 1;
    pfds[0] = (struct pollfd){.fd = w->sock_fd, .events = POLLIN, .revents = 0};
    int compile_idx = -1;
    if (w->async_compiler.notify_fd >= 0 && (has_compile || w->deferred_cb_len > 0u)) {
      compile_idx = (int)nfds;
      pfds[nfds++] = (struct pollfd){
          .fd = w->async_compiler.notify_fd, .events = POLLIN, .revents = 0};
    }
    int fence_idx = -1;
    if (w->slots_in_flight > 0) {
      vk_cmd_slot_t *head = w->inflight[w->slot_head];
      if (head->sync_fd_signaled) continue;
      if (head->sync_fd >= 0) {
        fence_idx = (int)nfds;
        pfds[nfds++] = (struct pollfd){.fd = head->sync_fd, .events = POLLIN, .revents = 0};
      }
    }
    nfds_t coh_start = nfds;
    if (w->seamless.enabled) {
      nfds += kido_vk_seamless_fill_pollfds(
          w, pfds + nfds, (nfds_t)(sizeof(pfds) / sizeof(pfds[0])) - nfds);
    }

    struct timespec ts;
    struct timespec *pts = NULL;
    if (w->slots_in_flight > 0 && fence_idx < 0) {
      uint64_t now = monotonic_ns();
      uint64_t age_ns = (now >= w->last_submit_ns) ? (now - w->last_submit_ns) : 0;
      if (age_ns < 500000ULL) {
        ts.tv_sec = 0;
        ts.tv_nsec = 5000L; /* 5 us tight poll for lockless completion-page wakeup */
      } else if (age_ns < 5000000ULL) {
        ts.tv_sec = 0;
        ts.tv_nsec = 25000L; /* 25 us */
      } else if (age_ns < 25000000ULL) {
        ts.tv_sec = 0;
        ts.tv_nsec = 100000L; /* 100 us */
      } else {
        ts.tv_sec = 0;
        ts.tv_nsec = 1000000L; /* 1 ms */
      }
      pts = &ts;
    } else {
      /* Event-driven wakeup on sock_fd, sync_fd, and async_compiler notify_fd. */
      ts.tv_sec = 0;
      ts.tv_nsec = 50000000L; /* 50 ms periodic safety wakeup */
      pts = &ts;
    }
    if (w->seamless.enabled && w->seamless.deferred_reply_slots > 0u) {
      if (!pts || ts.tv_sec > 0 || ts.tv_nsec > 250000L) {
        ts.tv_sec = 0;
        ts.tv_nsec = 250000L;
        pts = &ts;
      }
    }
    int pr = ppoll(pfds, nfds, pts, NULL);
    if (pr >= 0 && w->seamless.enabled && w->seamless.deferred_reply_slots > 0u) {
      kido_vk_seamless_poll_retire(w);
    }
    if (pr > 0) {
      if (fence_idx >= 0 && (pfds[fence_idx].revents & (POLLIN | POLLERR | POLLHUP)) &&
          w->slots_in_flight > 0) {
        slot_note_sync_fd_revents(w->inflight[w->slot_head], pfds[fence_idx].revents);
      }
      bool retire_ready = (compile_idx >= 0 && (pfds[compile_idx].revents & POLLIN)) ||
                          (fence_idx >= 0 && (pfds[fence_idx].revents & (POLLIN | POLLERR | POLLHUP)));
      if (retire_ready) {
        if (!poll_retire_completed(w)) return false;
      }
      if (w->seamless.enabled && nfds > coh_start) {
        if (kido_vk_seamless_stop_requested()) return false;
        for (nfds_t ci = coh_start; ci < nfds; ci++) {
          if (pfds[ci].revents != 0) {
            kido_vk_seamless_service_nonblock(w);
            break;
          }
        }
        if (kido_vk_seamless_stop_requested()) return false;
      }
      if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) break;
    }
    if (pr < 0) {
      if (errno == EINTR) {
        if (w->seamless.enabled && kido_vk_seamless_stop_requested()) return false;
        continue;
      }
      break;
    }
  }
  if (w->slots_in_flight == 0 && w->deferred_cb_len == 0u &&
      !async_compiler_has_pending(w) && w->pipe_cache.dirty) {
    /* Only flush pipeline cache after sustained RPC inactivity so active workloads never stall. */
    bool watch_drm = (w->kms.enabled && w->kms.drm_fd >= 0);
    for (;;) {
      if (w->seamless.enabled) {
        if (kido_vk_seamless_stop_requested()) return false;
        if (w->seamless.deferred_reply_slots > 0u) {
          kido_vk_seamless_poll_retire(w);
        }
      }
      uint64_t now = monotonic_ns();
      uint64_t ref_ns = w->pipe_cache.dirty_since_ns;
      if (w->last_rpc_ns > ref_ns) ref_ns = w->last_rpc_ns;
      uint64_t elapsed = (now >= ref_ns) ? (now - ref_ns) : 0ULL;
      if (elapsed >= w->pipe_cache.debounce_ns) {
        struct pollfd idle_pfd = {.fd = w->sock_fd, .events = POLLIN, .revents = 0};
        if (poll(&idle_pfd, 1, 0) == 0) {
          (void)kido_vk_cache_maybe_flush(&w->pipe_cache, w->device, now);
        }
        break;
      }
      uint64_t rem_ns = w->pipe_cache.debounce_ns - elapsed;
      struct timespec ts = {
          .tv_sec = (time_t)(rem_ns / 1000000000ULL),
          .tv_nsec = (long)(rem_ns % 1000000000ULL),
      };
      if (w->seamless.enabled && w->seamless.deferred_reply_slots > 0u) {
        if (ts.tv_sec > 0 || ts.tv_nsec > 250000L) {
          ts.tv_sec = 0;
          ts.tv_nsec = 250000L;
        }
      }
      enum {
        WORKER_IDLE_POLL_FDS = 2u
        + KIDO_SEAMLESS_MAX_POLL_FDS
      };
      struct pollfd idle_pfds[WORKER_IDLE_POLL_FDS];
      nfds_t idle_nfds = 1;
      idle_pfds[0] = (struct pollfd){.fd = w->sock_fd, .events = POLLIN, .revents = 0};
      int drm_idx = -1;
      if (watch_drm) {
        drm_idx = (int)idle_nfds;
        idle_pfds[idle_nfds++] = (struct pollfd){
            .fd = w->kms.drm_fd, .events = POLLIN, .revents = 0};
      }
      nfds_t idle_coh_start = idle_nfds;
      if (w->seamless.enabled) {
        idle_nfds += kido_vk_seamless_fill_pollfds(
            w, idle_pfds + idle_nfds, (nfds_t)(sizeof(idle_pfds) / sizeof(idle_pfds[0])) - idle_nfds);
      }
      int pr = ppoll(idle_pfds, idle_nfds, &ts, NULL);
      if (pr >= 0 && w->seamless.enabled && w->seamless.deferred_reply_slots > 0u) {
        kido_vk_seamless_poll_retire(w);
      }
      if (pr > 0) {
        if (drm_idx >= 0) {
          if (idle_pfds[drm_idx].revents & POLLIN) {
            kido_vk_kms_poll_events(&w->kms);
          }
          if (idle_pfds[drm_idx].revents & (POLLHUP | POLLERR | POLLNVAL)) {
            watch_drm = false;
          }
        }
        if (w->seamless.enabled && idle_nfds > idle_coh_start) {
          if (kido_vk_seamless_stop_requested()) return false;
          for (nfds_t ci = idle_coh_start; ci < idle_nfds; ci++) {
            if (idle_pfds[ci].revents != 0) {
              kido_vk_seamless_service_nonblock(w);
              break;
            }
          }
          if (kido_vk_seamless_stop_requested()) return false;
        }
        if (idle_pfds[0].revents == 0) continue;
        break;
      }
      if (pr < 0) {
        if (errno == EINTR) {
          if (w->seamless.enabled && kido_vk_seamless_stop_requested()) return false;
          continue;
        }
        break;
      }
    }
  }
  return true;
}

static bool match_flag_val(int argc, char **argv, int *idx, const char *flag, const char **out_val) {
  const char *arg = argv[*idx];
  size_t flen = strlen(flag);
  if (strcmp(arg, flag) == 0) {
    if (*idx + 1 >= argc) return false;
    *out_val = argv[++(*idx)];
    return true;
  }
  if (strncmp(arg, flag, flen) == 0 && arg[flen] == '=') {
    *out_val = arg + flen + 1;
    return true;
  }
  return false;
}

static bool parse_u64_arg(const char *s, uint64_t *out) {
  if (!s || s[0] < '0' || s[0] > '9') return false;
  errno = 0;
  char *end = NULL;
  unsigned long long v = strtoull(s, &end, 10);
  if (errno != 0 || !end || *end != '\0') return false;
  *out = (uint64_t)v;
  return true;
}

static bool parse_u32_arg(const char *s, uint32_t *out) {
  uint64_t v = 0;
  if (!parse_u64_arg(s, &v) || v > UINT32_MAX) return false;
  *out = (uint32_t)v;
  return true;
}

static bool parse_fd_arg(const char *s, int *out) {
  if (!s || s[0] < '0' || s[0] > '9') return false;
  errno = 0;
  char *end = NULL;
  long v = strtol(s, &end, 10);
  if (errno != 0 || !end || *end != '\0' || v < 0 || v > INT_MAX) return false;
  *out = (int)v;
  return true;
}

static void print_usage(void) {
  fprintf(stderr,
          "usage: kido-vk-worker --sock-fd FD --shm-fd FD --shm-bytes N [options] | --probe | --selftest\n"
          "options (bounded non-zero defaults; explicit positive overrides capped safely):\n"
          "  --max-inflight-cmds N        --max-clients N             --max-shm-bytes N\n"
          "  --max-vram-bytes N           --max-rpc-bytes N           --max-pso-specs N\n"
          "  --max-buffers-per-client N   --max-libs-per-client N     --max-fns-per-client N\n"
          "  --max-psos-per-client N      --max-queues-per-client N   --max-textures-per-client N\n"
          "  --air-cache=off|ro|rw        --air-cache-dir PATH\n"
          "  --max-samplers-per-client N  --max-ds-per-client N       --max-rpsos-per-client N\n"
          "  --max-chunk-dispatches N     --max-chunk-workgroups N\n"
          "  --gpu-drain-timeout MS (default 30000 ms)\n"
          "  --gpu-fence-timeout MS (default 10000 ms)\n"
          "  --gpu-compile-timeout MS (default 15000 ms)\n"
          "  --kmst-hmac-key-fd FD (32-byte shared HMAC-SHA256 key for KMST SPIR-V cache)\n"
          "  --headless-display           --display-size WxH\n"
          "  --display-frame-fd FD        --display-notify-fd FD\n"
          "  --kms-display auto|CARD[:CONNECTOR[:WxH[@HZ]]]\n"
          "  --seamless-sock UNIX_PATH (opt-in zero-copy IOSurface-to-DMA-BUF blit server)\n"
          "  --unsafe-no-robust-buffer-access (dev-only escape hatch when GPU lacks robustBufferAccess)\n"
          "  --unsafe-trust-unkeyed-kmst-spirv (dev-only: allow unkeyed KMST SPIR-V cache entries)\n");
}

static int parse_hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

static bool init_worker_kmst_hmac_key(worker_t *w, int key_fd) {
  if (key_fd >= 0) {
    uint8_t kbuf[KMST_SHA256_LEN];
    uint8_t extra = 0u;
    bool ok = pread_full(key_fd, kbuf, sizeof(kbuf), 0ULL);
    if (ok) {
      ssize_t tail;
      do {
        tail = pread(key_fd, &extra, 1u, (off_t)sizeof(kbuf));
      } while (tail < 0 && errno == EINTR);
      if (tail != 0) ok = false;
    }
    close(key_fd);
    if (!ok) {
      volatile uint8_t *vp = (volatile uint8_t *)kbuf;
      for (size_t i = 0; i < sizeof(kbuf); i++) vp[i] = 0u;
      return false;
    }
    memcpy(w->kmst_hmac_key, kbuf, sizeof(kbuf));
    volatile uint8_t *vp = (volatile uint8_t *)kbuf;
    for (size_t i = 0; i < sizeof(kbuf); i++) vp[i] = 0u;
    w->kmst_hmac_key_external = true;
    unsetenv("KIDO_KMST_HMAC_KEY");
    return true;
  }
  const char *env_hex = getenv("KIDO_KMST_HMAC_KEY");
  if (env_hex && env_hex[0] != '\0') {
    if (strlen(env_hex) != KMST_SHA256_LEN * 2u) {
      unsetenv("KIDO_KMST_HMAC_KEY");
      return false;
    }
    uint8_t kbuf[KMST_SHA256_LEN];
    for (size_t i = 0; i < KMST_SHA256_LEN; i++) {
      int hi = parse_hex_nibble(env_hex[i * 2u]);
      int lo = parse_hex_nibble(env_hex[i * 2u + 1u]);
      if (hi < 0 || lo < 0) {
        volatile uint8_t *vp = (volatile uint8_t *)kbuf;
        for (size_t j = 0; j < sizeof(kbuf); j++) vp[j] = 0u;
        unsetenv("KIDO_KMST_HMAC_KEY");
        return false;
      }
      kbuf[i] = (uint8_t)((hi << 4) | lo);
    }
    memcpy(w->kmst_hmac_key, kbuf, sizeof(kbuf));
    volatile uint8_t *vp = (volatile uint8_t *)kbuf;
    for (size_t i = 0; i < sizeof(kbuf); i++) vp[i] = 0u;
    w->kmst_hmac_key_external = true;
    /* Scrub key from environment before any sandbox subprocess can be forked. */
    unsetenv("KIDO_KMST_HMAC_KEY");
    return true;
  }
  /* Generate fresh per-process ephemeral 256-bit key so foreign unkeyed caches are never trusted. */
  for (size_t i = 0; i < KMST_SHA256_LEN; i += 8u) {
    uint64_t r = kido_vk_random_u64();
    memcpy(w->kmst_hmac_key + i, &r, 8u);
  }
  w->kmst_hmac_key_external = false;
  return true;
}

/* Reusable RPC payload reader: avoids per-RPC malloc/free and skips poll() when bytes are
 * already buffered in the Unix stream socket, while preserving incremental growth and deadline
 * timeout protection against slow or stalled peers. */
static bool read_rpc_payload_reusable(worker_t *w,
                                      int fd,
                                      size_t total_len,
                                      uint64_t timeout_ms,
                                      uint8_t **out_buf) {
  *out_buf = NULL;
  if (total_len == 0u) return true;

  bool has_deadline = (timeout_ms > 0ULL);
  bool deadline_init = false;
  uint64_t deadline = 0ULL;

  size_t init_cap = total_len;
  if (init_cap > (size_t)KMTL_WIRE_INIT_READ_CAP && w->rpc_in_cap < total_len) {
    init_cap = (w->rpc_in_cap >= (size_t)KMTL_WIRE_INIT_READ_CAP)
                   ? w->rpc_in_cap
                   : (size_t)KMTL_WIRE_INIT_READ_CAP;
  }
  if (w->rpc_in_cap < init_cap) {
    uint8_t *nb = (uint8_t *)realloc(w->rpc_in_buf, init_cap);
    if (!nb) return false;
    w->rpc_in_buf = nb;
    w->rpc_in_cap = init_cap;
  }

  size_t done = 0u;
  while (done < total_len) {
    if (done == w->rpc_in_cap) {
      size_t ncap = (w->rpc_in_cap > SIZE_MAX / 2u) ? total_len : (w->rpc_in_cap * 2u);
      if (ncap > total_len) ncap = total_len;
      uint8_t *nb = (uint8_t *)realloc(w->rpc_in_buf, ncap);
      if (!nb) return false;
      w->rpc_in_buf = nb;
      w->rpc_in_cap = ncap;
    }
    size_t want = total_len - done;
    if (want > w->rpc_in_cap - done) want = w->rpc_in_cap - done;
    ssize_t r = recv(fd, w->rpc_in_buf + done, want, MSG_DONTWAIT);
    if (r > 0) {
      done += (size_t)r;
      continue;
    }
    if (r == 0) return false;
    if (errno == EINTR) continue;
    if (errno == ENOTSOCK) {
      /* Fallback for non-socket descriptors. */
      uint8_t *tmp = NULL;
      if (!read_full_incremental(fd, total_len - done, timeout_ms, &tmp)) return false;
      if (w->rpc_in_cap < total_len) {
        uint8_t *nb = (uint8_t *)realloc(w->rpc_in_buf, total_len);
        if (!nb) { free(tmp); return false; }
        w->rpc_in_buf = nb;
        w->rpc_in_cap = total_len;
      }
      memcpy(w->rpc_in_buf + done, tmp, total_len - done);
      free(tmp);
      *out_buf = w->rpc_in_buf;
      return true;
    }
    if (errno != EAGAIN && errno != EWOULDBLOCK) return false;

    int wait_ms = -1;
    if (has_deadline) {
      uint64_t now = monotonic_ns();
      if (!deadline_init) {
        uint64_t add = (timeout_ms > UINT64_MAX / 1000000ULL) ? UINT64_MAX
                                                              : (timeout_ms * 1000000ULL);
        deadline = (add > UINT64_MAX - now) ? UINT64_MAX : (now + add);
        deadline_init = true;
      }
      if (now >= deadline) return false;
      uint64_t rem_ms = (deadline - now) / 1000000ULL;
      wait_ms = (rem_ms > (uint64_t)INT_MAX) ? INT_MAX : (int)rem_ms;
      if (wait_ms < 1) wait_ms = 1;
    }
    struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
    int pr = poll(&pfd, 1, wait_ms);
    if (pr < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (pr == 0 && has_deadline && monotonic_ns() >= deadline) return false;
  }

  *out_buf = w->rpc_in_buf;
  return true;
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--air-sandbox") == 0) {
      int sb_fd = -1;
      for (int j = 1; j < argc; j++) {
        if (strcmp(argv[j], "--sandbox-fd") == 0 && j + 1 < argc) {
          if (!parse_fd_arg(argv[++j], &sb_fd)) return 2;
        }
      }
      return run_air_sandbox(sb_fd);
    }
  }

  worker_t w;
  memset(&w, 0, sizeof(w));
  w.sock_fd = -1;
  w.shm_fd = -1;
  w.udmabuf_fd = -1;
  air_sandbox_init_pool(&w);
  w.kmtl_capture.fd = -1;
  vk_readback_buf_init(&w.web_rb[0].rb);
  vk_readback_buf_init(&w.web_rb[1].rb);
  init_worker_default_quotas(&w);
  {
    const char *stats_env = getenv("KIDO_VK_STATS");
    w.stats_enabled = (stats_env && stats_env[0] != '\0' && strcmp(stats_env, "0") != 0);
  }

  int sock_fd = -1;
  int shm_fd = -1;
  int kmst_key_fd = -1;
  bool headless_display = false;
  uint32_t display_w = KMTL_DISP_DEF_W;
  uint32_t display_h = KMTL_DISP_DEF_H;
  int display_frame_fd = -1;
  int display_notify_fd = -1;
  uint64_t shm_bytes = 0;
  for (int i = 1; i < argc; i++) {
    const char *val = NULL;
    if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
      print_usage();
      return 0;
    }
    if (strcmp(argv[i], "--probe") == 0) return run_probe();
    if (strcmp(argv[i], "--selftest") == 0) return run_selftest();
    if (strcmp(argv[i], "--unsafe-no-robust-buffer-access") == 0) {
      w.unsafe_allow_no_robust_buffer_access = true;
    } else if (match_flag_val(argc, argv, &i, "--sock-fd", &val)) {
      if (!parse_fd_arg(val, &sock_fd)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--shm-fd", &val)) {
      if (!parse_fd_arg(val, &shm_fd)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--shm-bytes", &val)) {
      if (!parse_u64_arg(val, &shm_bytes)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-inflight-cmds", &val)) {
      if (!parse_u32_arg(val, &w.max_inflight_cmds) || w.max_inflight_cmds == 0u ||
          w.max_inflight_cmds > KMTL_CAP_MAX_INFLIGHT_CMDS) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-clients", &val)) {
      if (!parse_u32_arg(val, &w.max_clients) || w.max_clients == 0u ||
          w.max_clients > KMTL_CAP_MAX_CLIENTS) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-buffers-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_buffers_per_client) || w.max_buffers_per_client == 0u ||
          w.max_buffers_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-libs-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_libs_per_client) || w.max_libs_per_client == 0u ||
          w.max_libs_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-fns-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_fns_per_client) || w.max_fns_per_client == 0u ||
          w.max_fns_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-psos-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_psos_per_client) || w.max_psos_per_client == 0u ||
          w.max_psos_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-queues-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_queues_per_client) || w.max_queues_per_client == 0u ||
          w.max_queues_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-textures-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_textures_per_client) || w.max_textures_per_client == 0u ||
          w.max_textures_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-samplers-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_samplers_per_client) || w.max_samplers_per_client == 0u ||
          w.max_samplers_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-ds-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_ds_per_client) || w.max_ds_per_client == 0u ||
          w.max_ds_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-rpsos-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_rpsos_per_client) || w.max_rpsos_per_client == 0u ||
          w.max_rpsos_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-pso-specs", &val)) {
      if (!parse_u32_arg(val, &w.max_pso_specs) || w.max_pso_specs == 0u ||
          w.max_pso_specs > KMTL_CAP_MAX_PSO_SPECS) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-rpc-bytes", &val)) {
      if (!parse_u32_arg(val, &w.max_rpc_bytes) || w.max_rpc_bytes == 0u ||
          w.max_rpc_bytes > KMTL_MAX_IN_PAYLOAD) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-chunk-dispatches", &val)) {
      if (!parse_u32_arg(val, &w.cfg_chunk_dispatches)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-chunk-workgroups", &val)) {
      if (!parse_u64_arg(val, &w.cfg_chunk_workgroups)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-shm-bytes", &val)) {
      if (!parse_u64_arg(val, &w.max_shm_bytes) || w.max_shm_bytes == 0ULL ||
          w.max_shm_bytes > KMTL_MAX_SHM_BYTES) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-vram-bytes", &val)) {
      if (!parse_u64_arg(val, &w.max_vram_bytes) || w.max_vram_bytes == 0ULL ||
          w.max_vram_bytes > KMTL_CAP_MAX_VRAM_BYTES) { print_usage(); return 2; }
      w.max_vram_explicit = true;
    } else if (match_flag_val(argc, argv, &i, "--gpu-drain-timeout", &val)) {
      if (!parse_u64_arg(val, &w.drain_timeout_ms) || w.drain_timeout_ms == 0ULL ||
          w.drain_timeout_ms > KMTL_CAP_TIMEOUT_MS) { print_usage(); return 2; }
      w.drain_timeout_explicit = true;
    } else if (match_flag_val(argc, argv, &i, "--gpu-fence-timeout", &val)) {
      if (!parse_u64_arg(val, &w.fence_timeout_ms) || w.fence_timeout_ms == 0ULL ||
          w.fence_timeout_ms > KMTL_CAP_TIMEOUT_MS) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--gpu-compile-timeout", &val)) {
      if (!parse_u64_arg(val, &w.compile_timeout_ms) || w.compile_timeout_ms == 0ULL ||
          w.compile_timeout_ms > KMTL_CAP_TIMEOUT_MS) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--kmst-hmac-key-fd", &val)) {
      if (kmst_key_fd >= 0 || !parse_fd_arg(val, &kmst_key_fd)) { print_usage(); return 2; }
    } else if (strcmp(argv[i], "--headless-display") == 0) {
      headless_display = true;
    } else if (match_flag_val(argc, argv, &i, "--display-size", &val)) {
      if (!kmtl_display_parse_size(val, &display_w, &display_h)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--display-frame-fd", &val)) {
      if (display_frame_fd >= 0 || !parse_fd_arg(val, &display_frame_fd)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--display-notify-fd", &val)) {
      if (display_notify_fd >= 0 || !parse_fd_arg(val, &display_notify_fd)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--kms-display", &val)) {
      if (!val || val[0] == '\0' || strlen(val) >= sizeof(w.kms_spec)) { print_usage(); return 2; }
      snprintf(w.kms_spec, sizeof(w.kms_spec), "%s", val);
    } else if (match_flag_val(argc, argv, &i, "--seamless-sock", &val)) {
      if (!val || val[0] == '\0' || strlen(val) >= sizeof(w.seamless_sock_path)) {
        print_usage();
        return 2;
      }
      snprintf(w.seamless_sock_path, sizeof(w.seamless_sock_path), "%s", val);
    } else if (match_flag_val(argc, argv, &i, "--air-cache", &val)) {
      kmtl_air_cache_mode_t parsed_mode = KMTL_AIR_CACHE_OFF;
      if (!val || val[0] == '\0' || strlen(val) >= sizeof(w.air_cache_mode_arg) ||
          !kmtl_air_cache_parse_mode(val, &parsed_mode)) {
        print_usage();
        return 2;
      }
      snprintf(w.air_cache_mode_arg, sizeof(w.air_cache_mode_arg), "%s", val);
    } else if (match_flag_val(argc, argv, &i, "--air-cache-dir", &val)) {
      if (!val || val[0] == '\0' || strlen(val) >= sizeof(w.air_cache_dir_arg)) {
        print_usage();
        return 2;
      }
      snprintf(w.air_cache_dir_arg, sizeof(w.air_cache_dir_arg), "%s", val);
    } else if (strcmp(argv[i], "--unsafe-trust-unkeyed-kmst-spirv") == 0) {
      w.unsafe_trust_unkeyed_kmst_spirv = true;
    } else {
      print_usage();
      return 2;
    }
  }
  uint64_t eff_max_shm = KMTL_MAX_SHM_BYTES;
  if (w.max_shm_bytes > 0 && w.max_shm_bytes < eff_max_shm) eff_max_shm = w.max_shm_bytes;
  if (eff_max_shm > (uint64_t)SIZE_MAX) eff_max_shm = (uint64_t)SIZE_MAX;
  if (sock_fd < 0 || shm_fd < 0 || shm_bytes < (64ULL << 20) ||
      shm_bytes > eff_max_shm || (shm_bytes & (KMTL_DARWIN_PAGE_SIZE - 1)) != 0) {
    print_usage();
    return 2;
  }

  /* Ensure sock_fd and shm_fd are never inherited by glslangValidator or AIR sandbox children. */
  fcntl(sock_fd, F_SETFD, FD_CLOEXEC);
  fcntl(shm_fd, F_SETFD, FD_CLOEXEC);
  /* Tighten timer slack so adaptive ppoll retires fences within microseconds. */
  prctl(PR_SET_TIMERSLACK, 1, 0, 0, 0);

  struct stat shm_st;
  if (fstat(shm_fd, &shm_st) != 0 || shm_st.st_size < 0 || (uint64_t)shm_st.st_size < shm_bytes) {
    fprintf(stderr, "kido-vk-worker: shm fd size mismatch\n");
    return 1;
  }

  w.sock_fd = sock_fd;
  w.shm_fd = shm_fd;
  w.shm_size = shm_bytes;
  w.display.frame_fd = -1;
  w.display.notify_fd = -1;
  if (headless_display) {
    if (!kido_vk_display_init(&w.display, display_w, display_h, display_frame_fd, display_notify_fd)) {
      fprintf(stderr, "kido-vk-worker: headless display init failed\n");
      return 2;
    }
  } else {
    if (display_frame_fd >= 0) close(display_frame_fd);
    if (display_notify_fd >= 0) close(display_notify_fd);
  }
  w.host_page_size = (uint32_t)getpagesize();
  if (w.host_page_size < KMTL_DARWIN_PAGE_SIZE) w.host_page_size = KMTL_DARWIN_PAGE_SIZE;
  if (!init_worker_kmst_hmac_key(&w, kmst_key_fd)) {
    fprintf(stderr, "kido-vk-worker: invalid KMST HMAC key\n");
    return 2;
  }
  w.next_handle = 1;
  w.next_buf_handle = 1;
  resolve_self_exe(w.self_exe, sizeof(w.self_exe));
  resolve_executable_in_path("glslangValidator", w.glslang_path, sizeof(w.glslang_path));

  w.shm_base = mmap_aligned_shm(shm_fd, shm_bytes, 65536u);
  if (!w.shm_base) {
    fprintf(stderr, "kido-vk-worker: mmap shm failed: %s\n", strerror(errno));
    return 1;
  }
  if (!kmtl_shm_init(&w.shm_alloc, shm_bytes)) {
    fprintf(stderr, "kido-vk-worker: shm allocator init failed\n");
    return 1;
  }
  if (!vk_init(&w)) {
    return 1;
  }
  pin_main_thread_to_fast_allowed_cpus(&w);
  w.kmtl_capture_enabled = kmtl_capture_open_from_env(&w.kmtl_capture, w.shm_size);
  if (w.kms_spec[0] != '\0') {
    if (!w.has_graphics || !w.has_dmabuf_ext || (!w.pfn_get_mem_fd && !w.pfn_get_mem_fd_props)) {
      fprintf(stderr, "kido-vk-worker: --kms-display requires Vulkan graphics and DMA-BUF support\n");
      return 1;
    }
    if (!kido_vk_kms_init(&w.kms, w.kms_spec, w.phys_dev, w.device, w.queue, w.queue_family,
                          w.cmd_pool, &w.mem_props, w.has_drm_mod_ext, w.has_ext_sem_fd,
                          w.pfn_get_mem_fd, w.pfn_get_mem_fd_props, w.pfn_get_sem_fd)) {
      return 1;
    }
    kido_vk_kms_set_release_cb(&w.kms, iosurf_drop_backing_cb, &w);
    if (!w.display.enabled) {
      w.display.enabled = true;
      w.display.default_width = w.kms.width;
      w.display.default_height = w.kms.height;
    }
  }

  if (w.seamless_sock_path[0] != '\0') {
    if (!kido_vk_seamless_init(&w, w.seamless_sock_path)) {
      kido_vk_kms_destroy(&w.kms);
      vk_destroy_device_objects(&w);
      return 1;
    }
  }

  for (;;) {
    if ((w.slots_in_flight > 0 || w.deferred_cb_len > 0u ||
         async_compiler_has_pending(&w) || w.pipe_cache.dirty) &&
        !wait_for_rpc_or_retire(&w)) {
      break;
    }
    if (w.seamless.enabled) {
      if (!kido_vk_seamless_wait_until_rpc_ready(&w)) {
        break;
      }
    }
    uint8_t frame_hdr[1 + sizeof(struct kmtl_req_hdr) + 8];
    int passed_fd = -1;
    if (!kmtl_recv_frame_header(sock_fd, frame_hdr, sizeof(frame_hdr), &passed_fd)) break;
    uint8_t frame_kind = frame_hdr[0];
    if (frame_kind != KMTL_FRAME_CHECKPOINT_FD &&
        frame_kind != KMTL_FRAME_RESTORE_FD &&
        frame_kind != KMTL_FRAME_GUEST_RPC_FD &&
        passed_fd >= 0) {
      close(passed_fd);
      passed_fd = -1;
    }
    struct kmtl_req_hdr req;
    uint32_t in_len = 0, out_cap = 0;
    memcpy(&req, frame_hdr + 1, sizeof(req));
    memcpy(&in_len, frame_hdr + 1 + sizeof(req), 4);
    memcpy(&out_cap, frame_hdr + 1 + sizeof(req) + 4, 4);
    uint32_t max_in = (w.max_rpc_bytes > 0u && w.max_rpc_bytes < KMTL_MAX_IN_PAYLOAD)
                          ? w.max_rpc_bytes
                          : KMTL_MAX_IN_PAYLOAD;
    if (in_len > max_in) {
      if (passed_fd >= 0) close(passed_fd);
      fprintf(stderr, "kido-vk-worker: oversized in_len %u (limit %u)\n", in_len, max_in);
      if ((uint64_t)in_len > (uint64_t)KMTL_MAX_IN_PAYLOAD * 2ULL ||
          !kmtl_drain_fd_bytes(sock_fd, (size_t)in_len, w.drain_timeout_ms)) {
        break;
      }
      if (!send_err(sock_fd, KMTL_ERR_INVAL, "RPC payload exceeds worker limit", out_cap)) {
        break;
      }
      continue;
    }
    uint8_t *in_buf = NULL;
    if (in_len > 0) {
      if (!read_rpc_payload_reusable(&w, sock_fd, in_len, w.drain_timeout_ms, &in_buf)) {
        if (passed_fd >= 0) close(passed_fd);
        break;
      }
    }
    if (w.kmtl_capture_enabled && kmtl_capture_is_active(&w.kmtl_capture) &&
        (frame_kind == KMTL_FRAME_GUEST_RPC || frame_kind == KMTL_FRAME_GUEST_RPC_PREFLUSHED)) {
      (void)kmtl_capture_write_rpc(&w.kmtl_capture, frame_kind, &req, in_buf, in_len, out_cap);
    }
    bool ok = handle_rpc(&w, frame_kind, &req, in_buf, in_len, out_cap, &passed_fd);
    w.last_rpc_ns = monotonic_ns();
    if (w.rpc_in_cap > (4u << 20)) {
      free(w.rpc_in_buf);
      w.rpc_in_buf = NULL;
      w.rpc_in_cap = 0u;
    }
    if (passed_fd >= 0) close(passed_fd);
    if (!ok) break;
  }

  bool clean_reset = reset_all(&w);
  if (w.kmtl_capture_enabled) {
    kmtl_capture_close(&w.kmtl_capture);
    w.kmtl_capture_enabled = false;
  }
  air_sandbox_kill(&w);
  if (w.alias_pass_split_count > 0ULL) {
    fprintf(stderr, "kido-vk-worker: aliased render-pass splits=%llu\n",
            (unsigned long long)w.alias_pass_split_count);
  }
  if (w.stats_enabled) {
    fprintf(stderr,
            "kido-vk-worker: stats compute_dispatches=%llu compute_barriers=%llu "
            "compute_push_desc_hits=%llu compute_desc_cache_skips=%llu "
            "compute_pipe_bind_skips=%llu compute_tg_spec_hits=%llu "
            "compute_tg_spec_misses=%llu queue_submits=%llu chunk_flushes=%llu "
            "alias_pass_splits=%llu staging_copy_bytes=%llu air2_naga_compiles=%llu "
            "air2_llvm_compiles=%llu air2_fallback_compiles=%llu\n",
            (unsigned long long)w.stats.compute_dispatches,
            (unsigned long long)w.stats.compute_barriers,
            (unsigned long long)w.stats.compute_push_desc_hits,
            (unsigned long long)w.stats.compute_desc_cache_skips,
            (unsigned long long)w.stats.compute_pipe_bind_skips,
            (unsigned long long)w.stats.compute_tg_spec_hits,
            (unsigned long long)w.stats.compute_tg_spec_misses,
            (unsigned long long)w.stats.queue_submits,
            (unsigned long long)w.stats.chunk_flushes,
            (unsigned long long)w.stats.alias_pass_splits,
            (unsigned long long)w.stats.staging_copy_bytes,
            (unsigned long long)w.stats.air2_naga_compiles,
            (unsigned long long)w.stats.air2_llvm_compiles,
            (unsigned long long)w.stats.air2_fallback_compiles);
  }
  kido_air2_session_destroy(&w.air_sess);
#if defined(__aarch64__)
  flush_pool_destroy(&w);
#endif
  if (w.seamless.enabled) {
    kido_vk_seamless_destroy(&w, clean_reset);
  }
  if (clean_reset) {
    worker_web_rb_destroy(&w);
    kido_vk_kms_destroy(&w.kms);
    vk_destroy_device_objects(&w);
  }
  if (w.surfaces_init) {
    kmtl_surface_table_destroy(&w.surfaces);
    w.surfaces_init = false;
  }
  if (w.iosurfaces.initialized) {
    kido_vk_iosurf_table_destroy(&w.iosurfaces, iosurf_drop_backing_cb, &w);
  }
  kido_vk_display_destroy(&w.display);
  free(w.clients);
  free(w.buffers);
  free(w.libraries);
  free(w.functions);
  free(w.pipelines);
  free(w.queues);
  free(w.textures);
  free(w.samplers);
  free(w.depth_stencils);
  free(w.render_pipelines);
  free(w.accel_structs);
  free(w.events);
  free(w.rpc_in_buf);
  w.rpc_in_buf = NULL;
  w.rpc_in_cap = 0u;
  kmtl_shm_destroy(&w.shm_alloc);
  munmap(w.shm_base, (size_t)w.shm_size);
  if (w.udmabuf_fd >= 0) close(w.udmabuf_fd);
  volatile uint8_t *kp = w.kmst_hmac_key;
  for (size_t i = 0; i < sizeof(w.kmst_hmac_key); i++) kp[i] = 0u;
  close(shm_fd);
  close(sock_fd);
  return 0;
}
