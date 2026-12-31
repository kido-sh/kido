/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Graphics and IOSurface RPC handlers for kmtl_core_worker_t.
 */
#define _GNU_SOURCE

#include "kmtl_core_worker.h"
#include "kmtl_chunk_hash.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define KMTL_CORE_DIFF_SCRATCH_BYTES (1u << 20)

bool kmtl_core_handle_in_use(void *ctx, uint64_t h) {
  const kmtl_core_worker_t *w = (const kmtl_core_worker_t *)ctx;
  if (!w || h == 0ULL) return true;
  for (size_t i = 0u; i < w->buffers_cap; i++)
    if (w->buffers[i].active && w->buffers[i].handle == h) return true;
  for (size_t i = 0u; i < w->libraries_cap; i++)
    if (w->libraries[i].active && w->libraries[i].handle == h) return true;
  for (size_t i = 0u; i < w->functions_cap; i++)
    if (w->functions[i].active && w->functions[i].handle == h) return true;
  for (size_t i = 0u; i < w->pipelines_cap; i++)
    if (w->pipelines[i].active && w->pipelines[i].handle == h) return true;
  for (size_t i = 0u; i < w->queues_cap; i++)
    if (w->queues[i].active && w->queues[i].handle == h) return true;
  for (size_t i = 0u; i < w->textures_cap; i++)
    if (w->textures[i].active && w->textures[i].handle == h) return true;
  for (size_t i = 0u; i < w->samplers_cap; i++)
    if (w->samplers[i].active && w->samplers[i].handle == h) return true;
  for (size_t i = 0u; i < w->depth_stencils_cap; i++)
    if (w->depth_stencils[i].active && w->depth_stencils[i].handle == h) return true;
  for (size_t i = 0u; i < w->render_psos_cap; i++)
    if (w->render_psos[i].active && w->render_psos[i].handle == h) return true;
  if (w->surfaces_init && kmtl_surface_find((kmtl_surface_table_t *)&w->surfaces, h, 0u) != NULL) {
    return true;
  }
  for (size_t i = 0u; i < w->events_cap; i++)
    if (w->events[i].active && w->events[i].handle == h) return true;
  for (size_t i = 0u; i < w->accels_cap; i++)
    if (w->accels[i].active && w->accels[i].handle == h) return true;
  return false;
}

kmtl_core_client_t *kmtl_core_find_client(kmtl_core_worker_t *w, uint32_t client_id) {
  for (size_t i = 0u; i < w->clients_cap; i++) {
    if (w->clients[i].active && w->clients[i].client_id == client_id) return &w->clients[i];
  }
  return NULL;
}

kmtl_core_buffer_t *kmtl_core_find_buffer(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid) {
  for (size_t i = 0u; i < w->buffers_cap; i++) {
    if (w->buffers[i].active && w->buffers[i].handle == handle &&
        (cid == 0u || w->buffers[i].client_id == cid)) {
      return &w->buffers[i];
    }
  }
  return NULL;
}

kmtl_core_texture_t *kmtl_core_find_texture(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid) {
  for (size_t i = 0u; i < w->textures_cap; i++) {
    if (w->textures[i].active && w->textures[i].handle == handle &&
        (cid == 0u || w->textures[i].client_id == cid)) {
      return &w->textures[i];
    }
  }
  return NULL;
}

kmtl_core_library_t *kmtl_core_find_library(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid) {
  for (size_t i = 0u; i < w->libraries_cap; i++) {
    if (w->libraries[i].active && w->libraries[i].handle == handle &&
        (cid == 0u || w->libraries[i].client_id == cid)) {
      return &w->libraries[i];
    }
  }
  return NULL;
}

kmtl_core_function_t *kmtl_core_find_function(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid) {
  for (size_t i = 0u; i < w->functions_cap; i++) {
    if (w->functions[i].active && w->functions[i].handle == handle &&
        (cid == 0u || w->functions[i].client_id == cid)) {
      return &w->functions[i];
    }
  }
  return NULL;
}

kmtl_core_pipeline_t *kmtl_core_find_pipeline(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid) {
  for (size_t i = 0u; i < w->pipelines_cap; i++) {
    if (w->pipelines[i].active && w->pipelines[i].handle == handle &&
        (cid == 0u || w->pipelines[i].client_id == cid)) {
      return &w->pipelines[i];
    }
  }
  return NULL;
}

kmtl_core_queue_t *kmtl_core_find_queue(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid) {
  for (size_t i = 0u; i < w->queues_cap; i++) {
    if (w->queues[i].active && w->queues[i].handle == handle &&
        (cid == 0u || w->queues[i].client_id == cid)) {
      return &w->queues[i];
    }
  }
  return NULL;
}

kmtl_core_sampler_t *kmtl_core_find_sampler(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid) {
  for (size_t i = 0u; i < w->samplers_cap; i++) {
    if (w->samplers[i].active && w->samplers[i].handle == handle &&
        (cid == 0u || w->samplers[i].client_id == cid)) {
      return &w->samplers[i];
    }
  }
  return NULL;
}

kmtl_core_depth_stencil_t *kmtl_core_find_ds(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid) {
  for (size_t i = 0u; i < w->depth_stencils_cap; i++) {
    if (w->depth_stencils[i].active && w->depth_stencils[i].handle == handle &&
        (cid == 0u || w->depth_stencils[i].client_id == cid)) {
      return &w->depth_stencils[i];
    }
  }
  return NULL;
}

kmtl_core_render_pso_t *kmtl_core_find_rpso(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid) {
  for (size_t i = 0u; i < w->render_psos_cap; i++) {
    if (w->render_psos[i].active && w->render_psos[i].handle == handle &&
        (cid == 0u || w->render_psos[i].client_id == cid)) {
      return &w->render_psos[i];
    }
  }
  return NULL;
}

static bool blob_ptr_seen(const kmtl_core_lib_blob_t *const *seen,
                          size_t count,
                          const kmtl_core_lib_blob_t *b) {
  for (size_t i = 0u; i < count; i++) {
    if (seen[i] == b) return true;
  }
  return false;
}

static bool blob_ptr_push(const kmtl_core_lib_blob_t ***seen,
                          size_t *count,
                          size_t *cap,
                          const kmtl_core_lib_blob_t *b,
                          uint32_t kind,
                          uint64_t *total_out) {
  if (!b || b->kind != kind) return true;
  if (blob_ptr_seen(*seen, *count, b)) return true;
  if (*count == *cap) {
    size_t ncap = 0u;
    const kmtl_core_lib_blob_t **na = (const kmtl_core_lib_blob_t **)kmtl_safe_grow_array(
        (void *)*seen, *cap, 32u, sizeof(*na), &ncap, false);
    if (!na) return false;
    *seen = na;
    *cap = ncap;
  }
  (*seen)[(*count)++] = b;
  if ((uint64_t)b->payload_len > UINT64_MAX - *total_out) *total_out = UINT64_MAX;
  else *total_out += (uint64_t)b->payload_len;
  return true;
}

bool kmtl_core_check_lib_quota_ex(const kmtl_core_worker_t *w,
                                  uint32_t kind,
                                  size_t single_bytes,
                                  size_t pending_total_bytes) {
  if (!w) return false;
  uint64_t single = (uint64_t)single_bytes;
  uint64_t pending = (uint64_t)pending_total_bytes;
  uint64_t total_cap = 0ULL;
  if (kind == KMST_LIB_SOURCE) {
    uint64_t per_src = w->quotas.max_lib_source_bytes ? w->quotas.max_lib_source_bytes
                                                      : KMTL_CORE_MAX_LIB_SOURCE_BYTES;
    if (single > per_src) return false;
    total_cap = w->quotas.max_total_lib_source_bytes ? w->quotas.max_total_lib_source_bytes
                                                     : KMTL_CORE_MAX_TOTAL_LIB_SOURCE_BYTES;
  } else {
    total_cap = w->quotas.max_total_lib_binary_bytes ? w->quotas.max_total_lib_binary_bytes
                                                     : KMTL_CORE_MAX_TOTAL_LIB_BINARY_BYTES;
  }
  if (single > total_cap || pending > total_cap - single) return false;
  uint64_t add = single + pending;

  const kmtl_core_lib_blob_t **seen = NULL;
  size_t seen_cnt = 0u, seen_cap = 0u;
  uint64_t used = 0ULL;
  bool ok = true;
  for (size_t i = 0u; i < w->libraries_cap && ok; i++) {
    if (w->libraries[i].active) {
      ok = blob_ptr_push(&seen, &seen_cnt, &seen_cap, w->libraries[i].lib_blob, kind, &used);
    }
  }
  for (size_t i = 0u; i < w->functions_cap && ok; i++) {
    if (w->functions[i].active) {
      ok = blob_ptr_push(&seen, &seen_cnt, &seen_cap, w->functions[i].lib_blob, kind, &used);
    }
  }
  for (size_t i = 0u; i < w->pipelines_cap && ok; i++) {
    if (w->pipelines[i].active) {
      ok = blob_ptr_push(&seen, &seen_cnt, &seen_cap, w->pipelines[i].lib_blob, kind, &used);
    }
  }
  for (size_t i = 0u; i < w->render_psos_cap && ok; i++) {
    if (w->render_psos[i].active) {
      ok = blob_ptr_push(&seen, &seen_cnt, &seen_cap, w->render_psos[i].vtx_lib_blob, kind, &used);
      if (ok && w->render_psos[i].has_frag) {
        ok = blob_ptr_push(&seen, &seen_cnt, &seen_cap, w->render_psos[i].frag_lib_blob, kind,
                           &used);
      }
    }
  }
  free((void *)seen);
  if (!ok) return false;
  return used <= total_cap - add;
}

bool kmtl_core_check_lib_quota(const kmtl_core_worker_t *w,
                               uint32_t cid,
                               uint32_t kind,
                               size_t add_bytes) {
  (void)cid;
  return kmtl_core_check_lib_quota_ex(w, kind, add_bytes, 0u);
}

bool kmtl_core_check_fn_quota(const kmtl_core_worker_t *w, uint32_t cid, size_t add_bytes) {
  (void)cid;
  if (!w) return false;
  uint64_t total_cap =
      w->quotas.max_total_fn_bytes ? w->quotas.max_total_fn_bytes : KMTL_CORE_MAX_TOTAL_FN_BYTES;
  uint64_t add = (uint64_t)add_bytes;
  if (add > total_cap) return false;
  uint64_t used = 0ULL;
  for (size_t i = 0u; i < w->functions_cap; i++) {
    if (w->functions[i].active) {
      if ((uint64_t)w->functions[i].payload_len > total_cap - used) return false;
      used += (uint64_t)w->functions[i].payload_len;
    }
  }
  for (size_t i = 0u; i < w->pipelines_cap; i++) {
    if (w->pipelines[i].active) {
      if ((uint64_t)w->pipelines[i].fn_payload_len > total_cap - used) return false;
      used += (uint64_t)w->pipelines[i].fn_payload_len;
    }
  }
  for (size_t i = 0u; i < w->render_psos_cap; i++) {
    if (w->render_psos[i].active) {
      uint64_t rbytes = (uint64_t)w->render_psos[i].vtx_payload_len +
                        (uint64_t)w->render_psos[i].frag_payload_len;
      if (rbytes > total_cap - used) return false;
      used += rbytes;
    }
  }
  return used <= total_cap - add;
}

static uint64_t min_inflight_epoch(const kmtl_core_worker_t *w) {
  if (!w || w->inflight_count == 0u) return UINT64_MAX;
  uint64_t m = UINT64_MAX;
  for (size_t i = 0u; i < w->inflight_count; i++) {
    if (w->inflight[i].epoch < m) m = w->inflight[i].epoch;
  }
  return m;
}

void kmtl_core_reap_deferred_shm(kmtl_core_worker_t *w) {
  if (!w || w->deferred_shm_count == 0u) return;
  uint64_t min_ep = min_inflight_epoch(w);
  size_t out = 0u;
  for (size_t i = 0u; i < w->deferred_shm_count; i++) {
    if (w->deferred_shm[i].retire_epoch < min_ep) {
      kmtl_shm_free(&w->shm_alloc, w->deferred_shm[i].shm_offset, w->deferred_shm[i].shm_len);
    } else {
      if (out != i) w->deferred_shm[out] = w->deferred_shm[i];
      out++;
    }
  }
  w->deferred_shm_count = out;
}

void kmtl_core_deferred_shm_free_or_now(kmtl_core_worker_t *w,
                                        uint64_t shm_off,
                                        uint64_t shm_len,
                                        uint64_t last_submit_epoch) {
  if (!w || shm_off == KMTL_SHM_OFFSET_NONE || shm_len == 0ULL) return;
  uint64_t min_ep = min_inflight_epoch(w);
  if (last_submit_epoch == 0ULL || last_submit_epoch < min_ep) {
    kmtl_shm_free(&w->shm_alloc, shm_off, shm_len);
    return;
  }
  if (w->deferred_shm_count == w->deferred_shm_cap) {
    size_t ncap = 0u;
    kmtl_core_deferred_shm_t *nd = (kmtl_core_deferred_shm_t *)kmtl_safe_grow_array(
        w->deferred_shm, w->deferred_shm_cap, 32u, sizeof(*nd), &ncap, false);
    if (!nd) {
      /* Cannot allocate deferral entry: quiesce before freeing to prevent GPU DMA UAF. */
      if (w->ops && w->backend_ctx &&
          w->ops->quiesce_drain(w->backend_ctx, w->quotas.drain_timeout_ms) == KMTL_OK) {
        kmtl_core_retire_completions(w);
        kmtl_shm_free(&w->shm_alloc, shm_off, shm_len);
      }
      return;
    }
    w->deferred_shm = nd;
    w->deferred_shm_cap = ncap;
  }
  w->deferred_shm[w->deferred_shm_count++] = (kmtl_core_deferred_shm_t){
      .shm_offset = shm_off,
      .shm_len = shm_len,
      .retire_epoch = last_submit_epoch,
  };
}

bool kmtl_core_reserve_inflight_slot(kmtl_core_worker_t *w) {
  if (!w) return false;
  if (w->inflight_count < w->inflight_cap) return true;
  size_t ncap = 0u;
  kmtl_core_inflight_t *ni = (kmtl_core_inflight_t *)kmtl_safe_grow_array(
      w->inflight, w->inflight_cap, 16u, sizeof(*ni), &ncap, false);
  if (!ni) return false;
  w->inflight = ni;
  w->inflight_cap = ncap;
  return true;
}

bool kmtl_core_track_inflight_submit(kmtl_core_worker_t *w,
                                     uint64_t queue_handle,
                                     uint32_t client_id,
                                     uint64_t seq,
                                     uint64_t epoch) {
  if (!kmtl_core_reserve_inflight_slot(w)) return false;
  w->inflight[w->inflight_count++] = (kmtl_core_inflight_t){
      .queue_handle = queue_handle,
      .client_id = client_id,
      .seq = seq,
      .epoch = epoch,
  };
  return true;
}

static void retire_inflight_entry(kmtl_core_worker_t *w,
                                  uint64_t queue_handle,
                                  uint32_t client_id,
                                  uint64_t seq) {
  size_t out = 0u;
  for (size_t i = 0u; i < w->inflight_count; i++) {
    if (w->inflight[i].queue_handle == queue_handle && w->inflight[i].client_id == client_id &&
        w->inflight[i].seq <= seq) {
      continue;
    }
    if (out != i) w->inflight[out] = w->inflight[i];
    out++;
  }
  w->inflight_count = out;
}

void kmtl_core_retire_completions(kmtl_core_worker_t *w) {
  if (!w || !w->ops || !w->backend_ctx) return;
  kmtl_gpu_completion_t comps[32];
  for (uint32_t round = 0u; round < 64u; round++) {
    size_t n = 0u;
    if (w->ops->poll_completions(w->backend_ctx, comps, 32u, &n) != KMTL_OK || n == 0u) break;
    for (size_t i = 0u; i < n; i++) {
      if (comps[i].status == KMTL_OK) {
        retire_inflight_entry(w, comps[i].queue_handle, comps[i].client_id, comps[i].seq);
      }
      kmtl_core_queue_t *q = kmtl_core_find_queue(w, comps[i].queue_handle, comps[i].client_id);
      if (!q) continue;
      if (comps[i].seq > q->completed_seq) q->completed_seq = comps[i].seq;
      if (comps[i].status != KMTL_OK && q->last_error == 0) {
        q->last_error = comps[i].status;
        q->error_seq = comps[i].seq;
      }
      q->last_start_ns = comps[i].start_ns;
      q->last_end_ns = comps[i].end_ns;
      q->timings[comps[i].seq & 63u] = (kmtl_core_seq_timing_t){
          .seq = comps[i].seq,
          .gpu_start_ns = comps[i].start_ns,
          .gpu_end_ns = comps[i].end_ns,
      };
      kmtl_core_client_t *c = kmtl_core_find_client(w, q->client_id);
      if (c && c->comp_len > 0ULL && q->comp_slot_idx > 0u &&
          q->comp_slot_idx <= c->comp_slot_count &&
          q->comp_slot_idx <= KMTL_MAX_COMPLETION_SLOTS) {
        uint64_t slot_rel = (uint64_t)(q->comp_slot_idx - 1u) * KMTL_COMPLETION_SLOT_SIZE;
        if (slot_rel + KMTL_COMPLETION_SLOT_SIZE <= c->comp_len &&
            c->comp_shm_off <= w->shm_size &&
            slot_rel + KMTL_COMPLETION_SLOT_SIZE <= w->shm_size - c->comp_shm_off) {
          void *slot_ptr = w->shm_base + c->comp_shm_off + slot_rel;
          int32_t rep_err = q->last_error ? q->last_error : comps[i].status;
          uint64_t rep_err_seq =
              q->last_error ? q->error_seq : (comps[i].status != KMTL_OK ? comps[i].seq : 0ULL);
          kmtl_comp_slot_write(slot_ptr, q->completed_seq, q->submitted_seq, rep_err,
                               q->comp_gen, q->last_start_ns, q->last_end_ns, rep_err_seq);
        }
      }
    }
    if (n < 32u) break;
  }
  kmtl_core_reap_deferred_shm(w);
}

static inline void chunk_hash_stream_update(uint32_t *cc,
                                            uint32_t *ci,
                                            const uint8_t *data,
                                            size_t len) {
  if (!data || len == 0u) return;
#if defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
  if (g_kmtl_has_arm64_crc32) {
    kmtl_chunk_hash_update_arm64_crc(cc, ci, data, len);
  } else {
    kmtl_chunk_hash_update_sw(cc, ci, data, len);
  }
#else
  kmtl_chunk_hash_update_sw(cc, ci, data, len);
#endif
}

void kmtl_core_handle_diff_buffer(kmtl_core_worker_t *w,
                                  const struct kmtl_req_hdr *req,
                                  const uint8_t *in_buf,
                                  uint32_t in_len,
                                  uint32_t out_cap,
                                  struct kmtl_resp_hdr *out_resp,
                                  uint8_t **out_extra,
                                  size_t *out_extra_len) {
  kmtl_core_buffer_t *b = kmtl_core_find_buffer(w, req->handle, req->client_id);
  if (!b) { out_resp->status = KMTL_ERR_INVALID_HANDLE; return; }
  if (in_len < sizeof(struct kmtl_buf_diff_req) || !in_buf) {
    out_resp->status = KMTL_ERR_INVAL;
    return;
  }
  struct kmtl_buf_diff_req dr;
  memcpy(&dr, in_buf, sizeof(dr));
  if (dr.chunk_bytes == 0u || dr.chunk_count == 0u ||
      dr.chunk_count > KMTL_BUF_DIFF_MAX_CHUNKS ||
      dr.offset > b->aligned_len || dr.length > b->aligned_len - dr.offset) {
    out_resp->status = KMTL_ERR_INVAL;
    return;
  }
  size_t need = sizeof(dr) + (size_t)dr.chunk_count * sizeof(uint64_t);
  if ((size_t)in_len < need) { out_resp->status = KMTL_ERR_INVAL; return; }
  if (dr.known_write_gen != 0ULL && dr.known_write_gen == b->gpu_write_gen) {
    out_resp->status = KMTL_OK;
    out_resp->arg0 = 0ULL;
    out_resp->arg1 = b->gpu_write_gen;
    return;
  }

  size_t bmap_len = ((size_t)dr.chunk_count + 7u) / 8u;
  uint8_t *bmap = (uint8_t *)calloc(1u, bmap_len);
  if (!bmap) { out_resp->status = KMTL_ERR_NOMEM; return; }

  size_t scratch_cap = (dr.length < (uint64_t)KMTL_CORE_DIFF_SCRATCH_BYTES)
                           ? (size_t)dr.length
                           : (size_t)KMTL_CORE_DIFF_SCRATCH_BYTES;
  uint8_t *scratch = scratch_cap ? (uint8_t *)malloc(scratch_cap) : NULL;
  if (scratch_cap > 0u && !scratch) {
    free(bmap);
    out_resp->status = KMTL_ERR_NOMEM;
    return;
  }

  pthread_once(&g_kmtl_chunk_hash_once, kmtl_chunk_hash_init_once);
  uint64_t dirty_cnt = 0ULL;
  uint64_t win_off = UINT64_MAX;
  uint64_t win_len = 0ULL;

  for (uint32_t ci = 0u; ci < dr.chunk_count; ci++) {
    uint64_t guest_h = 0ULL;
    memcpy(&guest_h, in_buf + sizeof(dr) + (size_t)ci * sizeof(uint64_t), sizeof(uint64_t));
    uint64_t c_off = (uint64_t)ci * (uint64_t)dr.chunk_bytes;
    uint64_t c_len = (c_off < dr.length) ? (dr.length - c_off) : 0ULL;
    if (c_len > (uint64_t)dr.chunk_bytes) c_len = (uint64_t)dr.chunk_bytes;

    uint32_t cc = 0xFFFFFFFFu;
    uint32_t ci_crc = 0xFFFFFFFFu;
    uint64_t done = 0ULL;
    while (done < c_len) {
      uint64_t abs_rel = c_off + done;
      if (win_off == UINT64_MAX || abs_rel < win_off || abs_rel >= win_off + win_len) {
        win_off = abs_rel;
        win_len = dr.length - win_off;
        if (win_len > (uint64_t)scratch_cap) win_len = (uint64_t)scratch_cap;
        int32_t rc = w->ops->buf_sync(w->backend_ctx, b->backend_buf, KMTL_SYNC_GPU_TO_HOST,
                                      dr.offset + win_off, win_len, scratch);
        if (rc != KMTL_OK) {
          free(scratch);
          free(bmap);
          out_resp->status = rc;
          return;
        }
      }
      uint64_t avail = (win_off + win_len) - abs_rel;
      uint64_t step = (c_len - done < avail) ? (c_len - done) : avail;
      chunk_hash_stream_update(&cc, &ci_crc, scratch + (abs_rel - win_off), (size_t)step);
      done += step;
    }
    cc ^= 0xFFFFFFFFu;
    ci_crc ^= 0xFFFFFFFFu;
    uint64_t host_h = ((uint64_t)ci_crc << 32) | (uint64_t)cc;
    if (host_h != guest_h) {
      bmap[ci >> 3] |= (uint8_t)(1u << (ci & 7u));
      dirty_cnt++;
    }
  }

  free(scratch);
  out_resp->status = KMTL_OK;
  out_resp->arg0 = dirty_cnt;
  out_resp->arg1 = b->gpu_write_gen;
  if (dirty_cnt > 0ULL) {
    if (bmap_len > (size_t)out_cap) {
      out_resp->status = KMTL_ERR_NOSPC;
      out_resp->extra_len = 0u;
    } else {
      *out_extra = bmap;
      *out_extra_len = bmap_len;
      out_resp->extra_len = (uint32_t)bmap_len;
      return;
    }
  }
  free(bmap);
}

static bool msl_is_ident_char(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         (c >= '0' && c <= '9') || c == '_';
}

static bool msl_match_word(const char *src, size_t slen, size_t pos, const char *kw, size_t kwlen) {
  if (pos + kwlen > slen || memcmp(src + pos, kw, kwlen) != 0) return false;
  if (pos > 0u && msl_is_ident_char(src[pos - 1u])) return false;
  if (pos + kwlen < slen && msl_is_ident_char(src[pos + kwlen])) return false;
  return true;
}

uint32_t kmtl_core_detect_msl_fn_type(const uint8_t *payload, size_t slen, const char *name) {
  if (!payload || slen == 0u || !name || name[0] == '\0') return 3u;
  const char *src = (const char *)payload;
  size_t nlen = strlen(name);
  for (size_t si = 0u; si + nlen <= slen; si++) {
    if (!msl_match_word(src, slen, si, name, nlen)) continue;
    size_t back = si;
    while (back > 0u && src[back - 1u] != ';' && src[back - 1u] != '}') back--;
    for (size_t bj = back; bj < si; bj++) {
      if (msl_match_word(src, si, bj, "kernel", 6u)) return 3u;
      if (msl_match_word(src, si, bj, "vertex", 6u)) return 1u;
      if (msl_match_word(src, si, bj, "fragment", 8u)) return 2u;
    }
    break;
  }
  return 3u;
}

kmtl_core_lib_blob_t *kmtl_core_lib_blob_create(uint32_t kind,
                                                const uint8_t sha256[KMST_SHA256_LEN],
                                                const uint8_t *data,
                                                size_t len) {
  kmtl_core_lib_blob_t *b = (kmtl_core_lib_blob_t *)calloc(1u, sizeof(*b));
  if (!b) return NULL;
  if (len > 0u) {
    b->payload = (uint8_t *)malloc(len);
    if (!b->payload) {
      free(b);
      return NULL;
    }
    memcpy(b->payload, data, len);
  }
  b->ref_count = 1u;
  b->kind = kind;
  memcpy(b->sha256, sha256, KMST_SHA256_LEN);
  b->payload_len = len;
  return b;
}

kmtl_core_lib_blob_t *kmtl_core_lib_blob_retain(kmtl_core_lib_blob_t *b) {
  if (!b) return NULL;
  if (b->ref_count == UINT32_MAX) return NULL;
  b->ref_count++;
  return b;
}

void kmtl_core_lib_blob_release(kmtl_core_lib_blob_t *b) {
  if (!b) return;
  if (b->ref_count > 1u) {
    b->ref_count--;
    return;
  }
  free(b->payload);
  free(b);
}

bool kmtl_core_write_tex_pixels(kmtl_core_worker_t *w, kmst_buf_t *sec, kmtl_core_texture_t *t) {
  if (!t || t->desc.storage_mode == KMTL_STORAGE_MODE_MEMORYLESS ||
      t->desc.sample_count > 1u || t->bpp == 0u) {
    return kmst_w_u32(sec, 0u);
  }
  kmtl_tex_aspect_info_t ai;
  if (!kmtl_pixfmt_aspect_info(t->desc.pixel_format, &ai) || ai.aspect_count == 0u) {
    return false;
  }
  uint32_t slices = kmtl_texture_slice_count(&t->desc);
  uint32_t mips = t->desc.mipmap_level_count ? t->desc.mipmap_level_count : 1u;
  if (slices == 0u || slices > UINT32_MAX / mips) return false;
  uint32_t sm = slices * mips;
  if (sm > UINT32_MAX / ai.aspect_count) return false;
  uint32_t total_subs = sm * ai.aspect_count;
  if (!kmst_w_u32(sec, total_subs)) return false;

  uint32_t base_h = (t->desc.texture_type == 0u || t->desc.texture_type == 1u) ? 1u : t->desc.height;
  uint32_t base_d = (t->desc.texture_type == 7u) ? (t->desc.depth ? t->desc.depth : 1u) : 1u;

  for (uint32_t s = 0u; s < slices; s++) {
    uint32_t mw = t->desc.width;
    uint32_t mh = base_h;
    uint32_t md = base_d;
    for (uint32_t m = 0u; m < mips; m++) {
      for (uint32_t a = 0u; a < ai.aspect_count; a++) {
        uint32_t acode = ai.aspect_codes[a];
        uint32_t abpp = ai.aspect_bpp[a];
        uint64_t bx = ((uint64_t)mw + (uint64_t)ai.block_w - 1ULL) / (uint64_t)ai.block_w;
        uint64_t by = ((uint64_t)mh + (uint64_t)ai.block_h - 1ULL) / (uint64_t)ai.block_h;
        uint64_t bpr = bx * (uint64_t)abpp;
        uint64_t bpi = bpr * by;
        uint64_t sub_bytes = bpi * (uint64_t)md;
        if (!kmst_w_u32(sec, s) || !kmst_w_u32(sec, m) || !kmst_w_u32(sec, acode) ||
            !kmst_w_u32(sec, mw) || !kmst_w_u32(sec, mh) || !kmst_w_u32(sec, md) ||
            !kmst_w_u64(sec, bpr) || !kmst_w_u64(sec, bpi)) {
          return false;
        }
        uint8_t *tmp = (uint8_t *)malloc((size_t)sub_bytes);
        if (!tmp) return false;
        kmtl_gpu_tex_xfer_t xfer = {
            .dir = KMTL_SYNC_GPU_TO_HOST,
            .aspect = acode,
            .slice = s,
            .level = m,
            .origin_x = 0u,
            .origin_y = 0u,
            .origin_z = 0u,
            .width = mw,
            .height = mh,
            .depth = md,
            .bytes_per_row = bpr,
            .bytes_per_image = bpi,
            .host_ptr = tmp,
            .host_len = (size_t)sub_bytes,
        };
        int32_t rc = w->ops->tex_xfer(w->backend_ctx, t->backend_tex, &xfer);
        bool ok = false;
        if (rc == KMTL_OK) {
          if (kmst_is_all_zero(tmp, (size_t)sub_bytes)) {
            ok = kmst_w_u8(sec, (uint8_t)KMST_DATA_ZERO) && kmst_w_u64(sec, 0ULL);
          } else {
            ok = kmst_w_u8(sec, (uint8_t)KMST_DATA_RAW) &&
                 kmst_w_u64(sec, sub_bytes) &&
                 kmst_w_bytes(sec, tmp, (size_t)sub_bytes);
          }
        }
        free(tmp);
        if (!ok) return false;
      }
      if (mw > 1u) mw >>= 1;
      if (mh > 1u) mh >>= 1;
      if (md > 1u) md >>= 1;
    }
  }
  return true;
}

static uint32_t count_client_textures(const kmtl_core_worker_t *w, uint32_t cid) {
  uint32_t n = 0u;
  for (size_t i = 0u; i < w->textures_cap; i++) {
    if (w->textures[i].active && w->textures[i].client_id == cid) n++;
  }
  return n;
}

static uint32_t count_client_samplers(const kmtl_core_worker_t *w, uint32_t cid) {
  uint32_t n = 0u;
  for (size_t i = 0u; i < w->samplers_cap; i++) {
    if (w->samplers[i].active && w->samplers[i].client_id == cid) n++;
  }
  return n;
}

static uint32_t count_client_ds(const kmtl_core_worker_t *w, uint32_t cid) {
  uint32_t n = 0u;
  for (size_t i = 0u; i < w->depth_stencils_cap; i++) {
    if (w->depth_stencils[i].active && w->depth_stencils[i].client_id == cid) n++;
  }
  return n;
}

static uint32_t count_client_rpsos(const kmtl_core_worker_t *w, uint32_t cid) {
  uint32_t n = 0u;
  for (size_t i = 0u; i < w->render_psos_cap; i++) {
    if (w->render_psos[i].active && w->render_psos[i].client_id == cid) n++;
  }
  return n;
}

static bool set_extra_copy_gfx(const void *src, size_t len, uint32_t out_cap,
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

bool kmtl_core_worker_dispatch_gfx(kmtl_core_worker_t *w,
                                   const struct kmtl_req_hdr *req,
                                   const uint8_t *in_buf,
                                   uint32_t in_len,
                                   uint32_t out_cap,
                                   struct kmtl_resp_hdr *out_resp,
                                   uint8_t **out_extra,
                                   size_t *out_extra_len) {
  if ((req->opcode == KMTL_OP_CREATE_TEXTURE || req->opcode == KMTL_OP_CREATE_SAMPLER ||
       req->opcode == KMTL_OP_CREATE_DEPTH_STENCIL ||
       req->opcode == KMTL_OP_CREATE_RENDER_PIPELINE) &&
      (w->dev_info.feature_flags & KMTL_FEAT_GRAPHICS) == 0u) {
    out_resp->status = KMTL_ERR_UNSUPP;
    return true;
  }
  if ((req->opcode == KMTL_OP_EXPORT_IOSURFACE || req->opcode == KMTL_OP_IMPORT_IOSURFACE) &&
      (w->dev_info.feature_flags & KMTL_FEAT_IOSURFACE) == 0u) {
    out_resp->status = KMTL_ERR_UNSUPP;
    return true;
  }
  switch (req->opcode) {
  case KMTL_OP_CREATE_TEXTURE: {
    if (!kmtl_core_find_client(w, req->client_id)) { out_resp->status = KMTL_ERR_NOENT; return true; }
    if (count_client_textures(w, req->client_id) >= w->quotas.max_textures_per_client) {
      out_resp->status = KMTL_ERR_NOSPC;
      return true;
    }
    if (in_len < sizeof(struct kmtl_texture_desc) || !in_buf) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    struct kmtl_texture_desc td;
    memcpy(&td, in_buf, sizeof(td));
    bool is_view = (td.flags & KMTL_TEX_DESC_FLAG_VIEW) != 0u;
    kmtl_core_texture_t *vpar = NULL;
    kmtl_core_tex_shared_t *sh = NULL;
    uint32_t bpp = 0u;
    uint64_t total_bytes = 0ULL;
    uint32_t eff_usage = td.usage;
    uint32_t abs_bl = 0u, abs_bs = 0u;
    bool inherited_iosurf = false;
    if (is_view) {
      vpar = kmtl_core_find_texture(w, td.parent_handle, req->client_id);
      if (!vpar || !vpar->backing_refcount) { out_resp->status = KMTL_ERR_INVALID_HANDLE; return true; }
      if (!kmtl_texture_validate_view_desc(&vpar->desc, &td)) {
        out_resp->status = KMTL_ERR_INVAL;
        return true;
      }
      uint32_t pgrant = vpar->grant_usage_mask ? vpar->grant_usage_mask : vpar->desc.usage;
      if (td.usage != 0u && pgrant != 0u && (td.usage & ~pgrant) != 0u) {
        out_resp->status = KMTL_ERR_PERM;
        return true;
      }
      eff_usage = td.usage ? td.usage : pgrant;
      td.usage = eff_usage;
      abs_bl = vpar->abs_base_level + td.base_level;
      abs_bs = vpar->abs_base_slice + td.base_slice;
      inherited_iosurf = vpar->is_iosurf_import;
      bpp = kmtl_pixfmt_bytes_per_pixel(td.pixel_format);
      if (bpp == 0u) { out_resp->status = KMTL_ERR_INVAL; return true; }
      sh = (kmtl_core_tex_shared_t *)vpar->backing_refcount;
      total_bytes = sh->vram_bytes;
    } else {
      if (!kmtl_texture_compute_total_bytes(&td, &bpp, &total_bytes)) {
        out_resp->status = KMTL_ERR_INVAL;
        return true;
      }
      if (total_bytes > w->quotas.max_vram_bytes ||
          w->vram_bytes_live > w->quotas.max_vram_bytes - total_bytes) {
        out_resp->status = KMTL_ERR_NOMEM;
        return true;
      }
    }
    uint64_t handle = 0ULL;
    if (!kmtl_handle_alloc_next(&w->handles, false, kmtl_core_handle_in_use, w, &handle)) {
      out_resp->status = KMTL_ERR_NOSPC;
      return true;
    }
    struct kmtl_texture_desc b_td = td;
    if (is_view) {
      b_td.base_level = abs_bl;
      b_td.base_slice = abs_bs;
    }
    kmtl_gpu_tex_desc_t gtd = {
        .handle = handle,
        .client_id = req->client_id,
        .desc = b_td,
        .flags = b_td.flags,
        .is_alias = is_view,
        .is_iosurf_import = inherited_iosurf,
        .parent_handle = is_view ? sh->root_handle : td.parent_handle,
        .grant_usage_mask = eff_usage,
        .parent_backend_tex = is_view ? sh->backend_tex : NULL,
    };
    void *backend_tex = NULL;
    int32_t rc = w->ops->tex_create(w->backend_ctx, &gtd, &backend_tex);
    if (rc != KMTL_OK) { out_resp->status = rc; return true; }

    if (!is_view) {
      sh = (kmtl_core_tex_shared_t *)calloc(1u, sizeof(*sh));
      if (!sh) {
        w->ops->tex_destroy(w->backend_ctx, backend_tex);
        out_resp->status = KMTL_ERR_NOMEM;
        return true;
      }
      sh->backend_tex = backend_tex;
      sh->root_handle = handle; sh->root_client_id = req->client_id;
      sh->ref_count = 1u;
      sh->vram_bytes = total_bytes;
      sh->create_desc = td;
    } else {
      sh->ref_count++;
    }

    size_t idx = SIZE_MAX;
    for (size_t i = 0u; i < w->textures_cap; i++) {
      if (!w->textures[i].active) { idx = i; break; }
    }
    if (idx == SIZE_MAX) {
      size_t ncap = 0u;
      kmtl_core_texture_t *nt = (kmtl_core_texture_t *)kmtl_safe_grow_array(
          w->textures, w->textures_cap, 32u, sizeof(*nt), &ncap, true);
      if (!nt) {
        w->ops->tex_destroy(w->backend_ctx, backend_tex);
        if (is_view) sh->ref_count--;
        else free(sh);
        out_resp->status = KMTL_ERR_NOMEM;
        return true;
      }
      idx = w->textures_cap;
      w->textures = nt;
      w->textures_cap = ncap;
    }
    w->textures[idx] = (kmtl_core_texture_t){
        .active = true,
        .handle = handle,
        .client_id = req->client_id,
        .desc = td,
        .flags = td.flags,
        .grant_usage_mask = eff_usage,
        .abs_base_level = abs_bl,
        .abs_base_slice = abs_bs,
        .bpp = bpp,
        .total_bytes = total_bytes,
        .is_alias = is_view,
        .is_view = is_view,
        .is_iosurf_import = inherited_iosurf,
        .is_a8 = (td.pixel_format == 1u),
        .alias_parent_handle = is_view ? sh->root_handle : 0ULL,
        .backend_tex = backend_tex,
        .backing_refcount = (uint32_t *)sh,
    };
    if (!is_view) w->vram_bytes_live += total_bytes;
    w->core_stats.textures_created++;
    uint32_t mips = td.mipmap_level_count ? td.mipmap_level_count : 1u;
    uint32_t samples = td.sample_count ? td.sample_count : 1u;
    out_resp->status = KMTL_OK;
    out_resp->handle = handle;
    out_resp->arg0 = total_bytes;
    out_resp->arg1 = ((uint64_t)mips & 0xFFFFFFFFULL) | (((uint64_t)samples & 0xFFFFFFFFULL) << 32);
    return true;
  }

  case KMTL_OP_DESTROY_TEXTURE: {
    kmtl_core_texture_t *t = kmtl_core_find_texture(w, req->handle, req->client_id);
    if (!t) { out_resp->status = KMTL_ERR_INVALID_HANDLE; return true; }
    if (t->is_surface_drawable || kmtl_core_tex_owned_by_surface(w, t->handle)) {
      out_resp->status = KMTL_ERR_BUSY;
      return true;
    }
    kmtl_core_release_texture_slot(w, t);
    out_resp->status = KMTL_OK;
    return true;
  }

  case KMTL_OP_TEXTURE_REPLACE_REGION: {
    kmtl_core_texture_t *t = kmtl_core_find_texture(w, req->handle, req->client_id);
    if (!t) { out_resp->status = KMTL_ERR_INVALID_HANDLE; return true; }
    if (t->is_iosurf_import && t->grant_usage_mask != 0u &&
        (t->grant_usage_mask & (0x02u | 0x04u)) == 0u) {
      out_resp->status = KMTL_ERR_PERM;
      return true;
    }
    if (in_len < sizeof(struct kmtl_tex_region_req) || !in_buf) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    struct kmtl_tex_region_req rr;
    memcpy(&rr, in_buf, sizeof(rr));
    if (rr.data_len > (uint64_t)(in_len - sizeof(rr))) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    uint32_t abpp = 0u;
    uint32_t aspect = kmtl_texture_resolve_xfer_aspect(t->desc.pixel_format, rr.flags, &abpp);
    uint64_t bpr = 0ULL, bpi = 0ULL;
    if (abpp == 0u ||
        !kmtl_texture_validate_xfer_layout(&t->desc, abpp, rr.slice, rr.mipmap_level, rr.x, rr.y,
                                           rr.z, rr.width, rr.height, rr.depth, rr.bytes_per_row,
                                           rr.bytes_per_image, rr.data_len, &bpr, &bpi, NULL)) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    kmtl_gpu_tex_xfer_t xfer = {
        .dir = KMTL_SYNC_HOST_TO_GPU,
        .aspect = aspect,
        .slice = rr.slice,
        .level = rr.mipmap_level,
        .origin_x = rr.x,
        .origin_y = rr.y,
        .origin_z = rr.z,
        .width = rr.width,
        .height = rr.height,
        .depth = rr.depth,
        .bytes_per_row = bpr,
        .bytes_per_image = bpi,
        .host_ptr = (void *)(in_buf + sizeof(rr)),
        .host_len = (size_t)rr.data_len,
    };
    out_resp->status = w->ops->tex_xfer(w->backend_ctx, t->backend_tex, &xfer);
    return true;
  }

  case KMTL_OP_TEXTURE_GET_BYTES: {
    kmtl_core_texture_t *t = kmtl_core_find_texture(w, req->handle, req->client_id);
    if (!t) { out_resp->status = KMTL_ERR_INVALID_HANDLE; return true; }
    if (in_len < sizeof(struct kmtl_tex_region_req) || !in_buf) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    struct kmtl_tex_region_req rr;
    memcpy(&rr, in_buf, sizeof(rr));
    if (rr.data_len == 0ULL || rr.data_len > (uint64_t)out_cap) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    uint32_t abpp = 0u;
    uint32_t aspect = kmtl_texture_resolve_xfer_aspect(t->desc.pixel_format, rr.flags, &abpp);
    uint64_t bpr = 0ULL, bpi = 0ULL;
    if (abpp == 0u ||
        !kmtl_texture_validate_xfer_layout(&t->desc, abpp, rr.slice, rr.mipmap_level, rr.x, rr.y,
                                           rr.z, rr.width, rr.height, rr.depth, rr.bytes_per_row,
                                           rr.bytes_per_image, rr.data_len, &bpr, &bpi, NULL)) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    /* Zero-initialize reply buffer so row/tail padding never exposes worker heap bytes. */
    uint8_t *dst = (uint8_t *)calloc(1u, (size_t)rr.data_len);
    if (!dst) { out_resp->status = KMTL_ERR_NOMEM; return true; }
    kmtl_gpu_tex_xfer_t xfer = {
        .dir = KMTL_SYNC_GPU_TO_HOST,
        .aspect = aspect,
        .slice = rr.slice,
        .level = rr.mipmap_level,
        .origin_x = rr.x,
        .origin_y = rr.y,
        .origin_z = rr.z,
        .width = rr.width,
        .height = rr.height,
        .depth = rr.depth,
        .bytes_per_row = bpr,
        .bytes_per_image = bpi,
        .host_ptr = dst,
        .host_len = (size_t)rr.data_len,
    };
    int32_t rc = w->ops->tex_xfer(w->backend_ctx, t->backend_tex, &xfer);
    if (rc != KMTL_OK) {
      free(dst);
      out_resp->status = rc;
      return true;
    }
    out_resp->status = KMTL_OK;
    out_resp->extra_len = (uint32_t)rr.data_len;
    *out_extra = dst;
    *out_extra_len = (size_t)rr.data_len;
    return true;
  }

  case KMTL_OP_CREATE_SAMPLER: {
    if (!kmtl_core_find_client(w, req->client_id)) { out_resp->status = KMTL_ERR_NOENT; return true; }
    if (count_client_samplers(w, req->client_id) >= w->quotas.max_samplers_per_client) {
      out_resp->status = KMTL_ERR_NOSPC;
      return true;
    }
    if (in_len < sizeof(struct kmtl_sampler_desc) || !in_buf) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    uint64_t handle = 0ULL;
    if (!kmtl_handle_alloc_next(&w->handles, false, kmtl_core_handle_in_use, w, &handle)) {
      out_resp->status = KMTL_ERR_NOSPC;
      return true;
    }
    struct kmtl_sampler_desc sd;
    memcpy(&sd, in_buf, sizeof(sd));
    void *bsamp = NULL;
    if (kmtl_gpu_backend_ops_has_sampler(w->ops)) {
      int32_t src = w->ops->sampler_create(w->backend_ctx, handle, req->client_id, &sd, &bsamp);
      if (src != KMTL_OK) { out_resp->status = src; return true; }
    }
    size_t idx = SIZE_MAX;
    for (size_t i = 0u; i < w->samplers_cap; i++) {
      if (!w->samplers[i].active) { idx = i; break; }
    }
    if (idx == SIZE_MAX) {
      size_t ncap = 0u;
      kmtl_core_sampler_t *ns = (kmtl_core_sampler_t *)kmtl_safe_grow_array(
          w->samplers, w->samplers_cap, 16u, sizeof(*ns), &ncap, true);
      if (!ns) {
        if (bsamp && kmtl_gpu_backend_ops_has_sampler(w->ops)) {
          w->ops->sampler_destroy(w->backend_ctx, bsamp);
        }
        out_resp->status = KMTL_ERR_NOMEM;
        return true;
      }
      idx = w->samplers_cap;
      w->samplers = ns;
      w->samplers_cap = ncap;
    }
    w->samplers[idx].active = true;
    w->samplers[idx].handle = handle;
    w->samplers[idx].client_id = req->client_id;
    w->samplers[idx].desc = sd;
    w->samplers[idx].backend_sampler = bsamp;
    out_resp->status = KMTL_OK;
    out_resp->handle = handle;
    return true;
  }

  case KMTL_OP_DESTROY_SAMPLER: {
    kmtl_core_sampler_t *s = kmtl_core_find_sampler(w, req->handle, req->client_id);
    if (!s) { out_resp->status = KMTL_ERR_INVALID_HANDLE; return true; }
    if (s->backend_sampler && kmtl_gpu_backend_ops_has_sampler(w->ops)) {
      w->ops->sampler_destroy(w->backend_ctx, s->backend_sampler);
    }
    memset(s, 0, sizeof(*s));
    out_resp->status = KMTL_OK;
    return true;
  }

  case KMTL_OP_CREATE_DEPTH_STENCIL: {
    if (!kmtl_core_find_client(w, req->client_id)) { out_resp->status = KMTL_ERR_NOENT; return true; }
    if (count_client_ds(w, req->client_id) >= w->quotas.max_ds_per_client) {
      out_resp->status = KMTL_ERR_NOSPC;
      return true;
    }
    if (in_len < sizeof(struct kmtl_depth_stencil_desc) || !in_buf) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    uint64_t handle = 0ULL;
    if (!kmtl_handle_alloc_next(&w->handles, false, kmtl_core_handle_in_use, w, &handle)) {
      out_resp->status = KMTL_ERR_NOSPC;
      return true;
    }
    struct kmtl_depth_stencil_desc dsd;
    memcpy(&dsd, in_buf, sizeof(dsd));
    void *bds = NULL;
    if (kmtl_gpu_backend_ops_has_ds(w->ops)) {
      int32_t drc = w->ops->ds_create(w->backend_ctx, handle, req->client_id, &dsd, &bds);
      if (drc != KMTL_OK) { out_resp->status = drc; return true; }
    }
    size_t idx = SIZE_MAX;
    for (size_t i = 0u; i < w->depth_stencils_cap; i++) {
      if (!w->depth_stencils[i].active) { idx = i; break; }
    }
    if (idx == SIZE_MAX) {
      size_t ncap = 0u;
      kmtl_core_depth_stencil_t *nd = (kmtl_core_depth_stencil_t *)kmtl_safe_grow_array(
          w->depth_stencils, w->depth_stencils_cap, 16u, sizeof(*nd), &ncap, true);
      if (!nd) {
        if (bds && kmtl_gpu_backend_ops_has_ds(w->ops)) w->ops->ds_destroy(w->backend_ctx, bds);
        out_resp->status = KMTL_ERR_NOMEM;
        return true;
      }
      idx = w->depth_stencils_cap;
      w->depth_stencils = nd;
      w->depth_stencils_cap = ncap;
    }
    w->depth_stencils[idx].active = true;
    w->depth_stencils[idx].handle = handle;
    w->depth_stencils[idx].client_id = req->client_id;
    w->depth_stencils[idx].desc = dsd;
    w->depth_stencils[idx].backend_ds = bds;
    out_resp->status = KMTL_OK;
    out_resp->handle = handle;
    return true;
  }

  case KMTL_OP_DESTROY_DEPTH_STENCIL: {
    kmtl_core_depth_stencil_t *d = kmtl_core_find_ds(w, req->handle, req->client_id);
    if (!d) { out_resp->status = KMTL_ERR_INVALID_HANDLE; return true; }
    if (d->backend_ds && kmtl_gpu_backend_ops_has_ds(w->ops)) {
      w->ops->ds_destroy(w->backend_ctx, d->backend_ds);
    }
    memset(d, 0, sizeof(*d));
    out_resp->status = KMTL_OK;
    return true;
  }

  case KMTL_OP_CREATE_RENDER_PIPELINE: {
    if (!kmtl_core_find_client(w, req->client_id)) { out_resp->status = KMTL_ERR_NOENT; return true; }
    if (count_client_rpsos(w, req->client_id) >= w->quotas.max_rpsos_per_client) {
      out_resp->status = KMTL_ERR_NOSPC;
      return true;
    }
    if (in_len < sizeof(struct kmtl_render_pipeline_desc) || !in_buf) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    struct kmtl_render_pipeline_desc rpd;
    memcpy(&rpd, in_buf, sizeof(rpd));
    kmtl_core_function_t *vfn = kmtl_core_find_function(w, rpd.vertex_fn_handle, req->client_id);
    if (!vfn) { out_resp->status = KMTL_ERR_INVALID_HANDLE; return true; }
    kmtl_core_function_t *ffn = NULL;
    if (rpd.fragment_fn_handle != 0ULL) {
      ffn = kmtl_core_find_function(w, rpd.fragment_fn_handle, req->client_id);
      if (!ffn) { out_resp->status = KMTL_ERR_INVALID_HANDLE; return true; }
    }
    uint64_t handle = 0ULL;
    if (!kmtl_handle_alloc_next(&w->handles, false, kmtl_core_handle_in_use, w, &handle)) {
      out_resp->status = KMTL_ERR_NOSPC;
      return true;
    }
    kmtl_gpu_pso_desc_t pdesc = {
        .handle = handle,
        .client_id = req->client_id,
        .is_render = true,
        .artifact_format = KMTL_ARTIFACT_NULL,
        .artifact_ptr = vfn->payload,
        .artifact_len = vfn->payload_len,
        .lib_ptr = vfn->lib_blob ? vfn->lib_blob->payload : NULL,
        .lib_len = vfn->lib_blob ? vfn->lib_blob->payload_len : 0u,
        .lib_kind = vfn->lib_blob ? vfn->lib_blob->kind : 0u,
        .entry_name = vfn->name,
        .render_desc_ptr = in_buf,
        .render_desc_len = (size_t)in_len,
    };
    kmtl_gpu_pso_desc_t fdesc;
    memset(&fdesc, 0, sizeof(fdesc));
    if (ffn) {
      fdesc.handle = handle;
      fdesc.client_id = req->client_id;
      fdesc.is_render = true;
      fdesc.artifact_format = KMTL_ARTIFACT_NULL;
      fdesc.artifact_ptr = ffn->payload;
      fdesc.artifact_len = ffn->payload_len;
      fdesc.lib_ptr = ffn->lib_blob ? ffn->lib_blob->payload : NULL;
      fdesc.lib_len = ffn->lib_blob ? ffn->lib_blob->payload_len : 0u;
      fdesc.lib_kind = ffn->lib_blob ? ffn->lib_blob->kind : 0u;
      fdesc.entry_name = ffn->name;
      fdesc.render_desc_ptr = in_buf;
      fdesc.render_desc_len = (size_t)in_len;
    }
    size_t fplen = (ffn ? ffn->payload_len : 0u);
    if (fplen > SIZE_MAX - vfn->payload_len ||
        ((vfn->payload_len + fplen) > 0u &&
         !kmtl_core_check_fn_quota(w, req->client_id, vfn->payload_len + fplen))) {
      out_resp->status = KMTL_ERR_NOSPC;
      return true;
    }
    void *backend_pso = NULL;
    int32_t rc = kmtl_gpu_backend_ops_has_render_pso_create(w->ops)
                     ? w->ops->render_pso_create(w->backend_ctx, &pdesc, ffn ? &fdesc : NULL,
                                                 in_buf, (size_t)in_len, &backend_pso)
                     : w->ops->pso_create(w->backend_ctx, &pdesc, &backend_pso);
    if (rc != KMTL_OK) { out_resp->status = rc; return true; }

    uint8_t *copy = (uint8_t *)malloc((size_t)in_len);
    uint8_t *vtx_copy = vfn->payload_len ? (uint8_t *)malloc(vfn->payload_len) : NULL;
    uint8_t *frag_copy = (ffn && ffn->payload_len) ? (uint8_t *)malloc(ffn->payload_len) : NULL;
    kmtl_core_lib_blob_t *vtx_lb = vfn->lib_blob ? kmtl_core_lib_blob_retain(vfn->lib_blob) : NULL;
    kmtl_core_lib_blob_t *frag_lb =
        (ffn && ffn->lib_blob) ? kmtl_core_lib_blob_retain(ffn->lib_blob) : NULL;
    if (!copy || (vfn->payload_len && !vtx_copy) || (ffn && ffn->payload_len && !frag_copy) ||
        (vfn->lib_blob && !vtx_lb) || (ffn && ffn->lib_blob && !frag_lb)) {
      kmtl_core_lib_blob_release(vtx_lb);
      kmtl_core_lib_blob_release(frag_lb);
      free(copy);
      free(vtx_copy);
      free(frag_copy);
      w->ops->pso_destroy(w->backend_ctx, backend_pso);
      out_resp->status = KMTL_ERR_NOMEM;
      return true;
    }
    memcpy(copy, in_buf, (size_t)in_len);
    if (vfn->payload_len) memcpy(vtx_copy, vfn->payload, vfn->payload_len);
    if (ffn && ffn->payload_len) memcpy(frag_copy, ffn->payload, ffn->payload_len);

    size_t idx = SIZE_MAX;
    for (size_t i = 0u; i < w->render_psos_cap; i++) {
      if (!w->render_psos[i].active) { idx = i; break; }
    }
    if (idx == SIZE_MAX) {
      size_t ncap = 0u;
      kmtl_core_render_pso_t *nr = (kmtl_core_render_pso_t *)kmtl_safe_grow_array(
          w->render_psos, w->render_psos_cap, 16u, sizeof(*nr), &ncap, true);
      if (!nr) {
        kmtl_core_lib_blob_release(vtx_lb);
        kmtl_core_lib_blob_release(frag_lb);
        w->ops->pso_destroy(w->backend_ctx, backend_pso);
        free(copy);
        free(vtx_copy);
        free(frag_copy);
        out_resp->status = KMTL_ERR_NOMEM;
        return true;
      }
      idx = w->render_psos_cap;
      w->render_psos = nr;
      w->render_psos_cap = ncap;
    }
    kmtl_core_render_pso_t *rp = &w->render_psos[idx];
    memset(rp, 0, sizeof(*rp));
    rp->active = true;
    rp->handle = handle;
    rp->client_id = req->client_id;
    rp->vtx_lib_blob = vtx_lb;
    memcpy(rp->vtx_sha256, vfn->sha256, KMST_SHA256_LEN);
    memcpy(rp->vtx_lib_sha256, vfn->lib_sha256, KMST_SHA256_LEN);
    snprintf(rp->vtx_name, sizeof(rp->vtx_name), "%s", vfn->name);
    rp->vtx_payload = vtx_copy;
    rp->vtx_payload_len = vfn->payload_len;
    rp->has_frag = (ffn != NULL);
    if (ffn) {
      rp->frag_lib_blob = frag_lb;
      memcpy(rp->frag_sha256, ffn->sha256, KMST_SHA256_LEN);
      memcpy(rp->frag_lib_sha256, ffn->lib_sha256, KMST_SHA256_LEN);
      snprintf(rp->frag_name, sizeof(rp->frag_name), "%s", ffn->name);
      rp->frag_payload = frag_copy;
      rp->frag_payload_len = ffn->payload_len;
    }
    rp->desc_payload = copy;
    rp->desc_len = (size_t)in_len;
    rp->backend_pso = backend_pso;
    w->core_stats.psos_created++;
    out_resp->status = KMTL_OK;
    out_resp->handle = handle;
    return true;
  }

  case KMTL_OP_DESTROY_RENDER_PIPELINE: {
    kmtl_core_render_pso_t *rp = kmtl_core_find_rpso(w, req->handle, req->client_id);
    if (!rp) { out_resp->status = KMTL_ERR_INVALID_HANDLE; return true; }
    if (rp->backend_pso) w->ops->pso_destroy(w->backend_ctx, rp->backend_pso);
    kmtl_core_lib_blob_release(rp->vtx_lib_blob);
    kmtl_core_lib_blob_release(rp->frag_lib_blob);
    free(rp->vtx_payload);
    free(rp->frag_payload);
    free(rp->desc_payload);
    w->core_stats.psos_destroyed++;
    memset(rp, 0, sizeof(*rp));
    out_resp->status = KMTL_OK;
    return true;
  }

  case KMTL_OP_EXPORT_IOSURFACE: {
    kmtl_core_texture_t *t = kmtl_core_find_texture(w, req->handle, req->client_id);
    if (!t || !t->backing_refcount) { out_resp->status = KMTL_ERR_INVALID_HANDLE; return true; }
    kido_vk_iosurf_meta_t meta;
    memset(&meta, 0, sizeof(meta));
    meta.width = t->desc.width;
    meta.height = t->desc.height;
    meta.depth = t->desc.depth;
    meta.mip_levels = t->desc.mipmap_level_count ? t->desc.mipmap_level_count : 1u;
    meta.sample_count = t->desc.sample_count ? t->desc.sample_count : 1u;
    meta.array_length = t->desc.array_length ? t->desc.array_length : 1u;
    meta.pixel_format = t->desc.pixel_format;
    meta.bytes_per_row = kido_vk_iosurf_compute_bpr(t->desc.width, 1u, t->bpp, (uint32_t)req->arg1);
    meta.texture_type = t->desc.texture_type;
    meta.storage_mode = t->desc.storage_mode;
    meta.usage = t->grant_usage_mask ? t->grant_usage_mask : t->desc.usage;
    meta.flags = (uint32_t)req->arg0;
    meta.base_level = t->abs_base_level;
    meta.level_count = t->desc.level_count ? t->desc.level_count : meta.mip_levels;
    meta.base_slice = t->abs_base_slice;
    meta.slice_count = t->desc.slice_count ? t->desc.slice_count : kmtl_texture_slice_count(&t->desc);

    kido_vk_iosurf_entry_t *ent = NULL;
    bool took_ref = false;
    kmtl_core_tex_shared_t *sh = (kmtl_core_tex_shared_t *)t->backing_refcount;
    int32_t rc = kido_vk_iosurf_export(&w->iosurfaces, t->handle, t->client_id, sh, &meta,
                                       &ent, &took_ref);
    if (rc != KMTL_OK) { out_resp->status = rc; return true; }
    if (took_ref) sh->ref_count++;
    struct kmtl_iosurface_info info;
    kido_vk_iosurf_fill_info(ent, &info);
    out_resp->status = KMTL_OK;
    out_resp->handle = req->handle;
    out_resp->arg0 = ((uint64_t)info.width & 0xFFFFFFFFULL) |
                     (((uint64_t)info.height & 0xFFFFFFFFULL) << 32);
    out_resp->arg1 = ((uint64_t)info.pixel_format & 0xFFFFFFFFULL) |
                     (((uint64_t)info.bytes_per_row & 0xFFFFFFFFULL) << 32);
    (void)set_extra_copy_gfx(&info, sizeof(info), out_cap, out_resp, out_extra, out_extra_len);
    return true;
  }

  case KMTL_OP_IMPORT_IOSURFACE: {
    if (!kmtl_core_find_client(w, req->client_id)) { out_resp->status = KMTL_ERR_NOENT; return true; }
    if (count_client_textures(w, req->client_id) >= w->quotas.max_textures_per_client) {
      out_resp->status = KMTL_ERR_NOSPC;
      return true;
    }
    if (in_len < sizeof(struct kmtl_iosurface_import_req) || !in_buf) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    struct kmtl_iosurface_import_req ir;
    memcpy(&ir, in_buf, sizeof(ir));
    kido_vk_iosurf_entry_t *ent = kido_vk_iosurf_lookup_token(&w->iosurfaces, ir.token);
    if (!ent || !ent->backing) { out_resp->status = KMTL_ERR_INVALID_HANDLE; return true; }
    uint32_t eff_usage = 0u;
    if (!kido_vk_iosurf_attenuate_usage(ent->meta.usage, ir.usage_override, &eff_usage)) {
      out_resp->status = KMTL_ERR_PERM;
      return true;
    }
    uint64_t handle = 0ULL;
    if (!kmtl_handle_alloc_next(&w->handles, false, kmtl_core_handle_in_use, w, &handle)) {
      out_resp->status = KMTL_ERR_NOSPC;
      return true;
    }
    int32_t rc = kido_vk_iosurf_attach_holder(&w->iosurfaces, ent, handle, req->client_id);
    if (rc != KMTL_OK) { out_resp->status = rc; return true; }

    kmtl_core_tex_shared_t *sh = (kmtl_core_tex_shared_t *)ent->backing;
    struct kmtl_texture_desc td;
    memset(&td, 0, sizeof(td));
    td.texture_type = ent->meta.texture_type;
    td.pixel_format = ent->meta.pixel_format;
    td.width = ent->meta.width;
    td.height = ent->meta.height;
    td.depth = ent->meta.depth;
    td.mipmap_level_count = ent->meta.level_count ? ent->meta.level_count : ent->meta.mip_levels;
    td.sample_count = ent->meta.sample_count;
    td.array_length = ent->meta.array_length;
    td.storage_mode = ent->meta.storage_mode;
    td.usage = eff_usage;
    td.base_level = ent->meta.base_level;
    td.level_count = ent->meta.level_count ? ent->meta.level_count : ent->meta.mip_levels;
    td.base_slice = ent->meta.base_slice;
    td.slice_count = ent->meta.slice_count ? ent->meta.slice_count : kmtl_texture_slice_count(&td);
    uint32_t root_mips = sh->create_desc.mipmap_level_count ? sh->create_desc.mipmap_level_count : 1u;
    uint32_t root_slices = kmtl_texture_slice_count(&sh->create_desc);
    bool restricted_view =
        (td.base_level != 0u || td.base_slice != 0u || td.level_count < root_mips ||
         td.slice_count < root_slices || td.pixel_format != sh->create_desc.pixel_format ||
         td.texture_type != sh->create_desc.texture_type);
    if (restricted_view) td.flags |= KMTL_TEX_DESC_FLAG_VIEW;

    kmtl_gpu_tex_desc_t agtd = {
        .handle = handle,
        .client_id = req->client_id,
        .desc = td,
        .flags = ent->meta.flags | (restricted_view ? KMTL_TEX_DESC_FLAG_VIEW : 0u),
        .is_alias = true,
        .is_iosurf_import = true,
        .parent_handle = sh->root_handle,
        .grant_usage_mask = eff_usage,
        .parent_backend_tex = sh->backend_tex,
    };
    void *alias_btex = NULL;
    int32_t trc = w->ops->tex_create(w->backend_ctx, &agtd, &alias_btex);
    if (trc != KMTL_OK) {
      kido_vk_iosurf_release_handle(&w->iosurfaces, handle, kmtl_core_iosurf_drop_cb, w);
      out_resp->status = trc;
      return true;
    }

    size_t idx = SIZE_MAX;
    for (size_t i = 0u; i < w->textures_cap; i++) {
      if (!w->textures[i].active) { idx = i; break; }
    }
    if (idx == SIZE_MAX) {
      size_t ncap = 0u;
      kmtl_core_texture_t *nt = (kmtl_core_texture_t *)kmtl_safe_grow_array(
          w->textures, w->textures_cap, 32u, sizeof(*nt), &ncap, true);
      if (!nt) {
        w->ops->tex_destroy(w->backend_ctx, alias_btex);
        kido_vk_iosurf_release_handle(&w->iosurfaces, handle, kmtl_core_iosurf_drop_cb, w);
        out_resp->status = KMTL_ERR_NOMEM;
        return true;
      }
      idx = w->textures_cap;
      w->textures = nt;
      w->textures_cap = ncap;
    }
    sh->ref_count++;

    w->textures[idx] = (kmtl_core_texture_t){
        .active = true,
        .handle = handle,
        .client_id = req->client_id,
        .desc = td,
        .flags = ent->meta.flags,
        .grant_usage_mask = eff_usage,
        .abs_base_level = ent->meta.base_level,
        .abs_base_slice = ent->meta.base_slice,
        .bpp = kmtl_pixfmt_bytes_per_pixel(td.pixel_format),
        .total_bytes = sh->vram_bytes,
        .is_alias = true,
        .is_view = restricted_view,
        .is_iosurf_import = true,
        .is_a8 = (td.pixel_format == 1u),
        .alias_parent_handle = sh->root_handle,
        .backend_tex = alias_btex,
        .backing_refcount = (uint32_t *)sh,
    };
    struct kmtl_iosurface_info info;
    kido_vk_iosurf_fill_info(ent, &info);
    info.usage = eff_usage;
    uint32_t mips = td.mipmap_level_count ? td.mipmap_level_count : 1u;
    uint32_t samples = td.sample_count ? td.sample_count : 1u;
    out_resp->status = KMTL_OK;
    out_resp->handle = handle;
    out_resp->arg0 = sh->vram_bytes;
    out_resp->arg1 = ((uint64_t)mips & 0xFFFFFFFFULL) | (((uint64_t)samples & 0xFFFFFFFFULL) << 32);
    if (out_cap >= sizeof(info)) {
      (void)set_extra_copy_gfx(&info, sizeof(info), out_cap, out_resp, out_extra, out_extra_len);
    }
    return true;
  }

  default:
    return false;
  }
}

bool kmtl_core_lookup_tex_info_cb(void *ctx,
                                  uint32_t client_id,
                                  uint64_t handle,
                                  kmtl_cmd_tex_info_t *out_info) {
  kmtl_core_worker_t *w = (kmtl_core_worker_t *)ctx;
  kmtl_core_texture_t *t = kmtl_core_find_texture(w, handle, client_id);
  if (!t || !out_info) return false;
  memset(out_info, 0, sizeof(*out_info));
  out_info->desc = t->desc;
  out_info->abs_base_level = t->abs_base_level;
  out_info->abs_base_slice = t->abs_base_slice;
  out_info->grant_usage_mask = t->grant_usage_mask;
  out_info->is_iosurf_import = t->is_iosurf_import;
  out_info->is_sw_bc = t->is_sw_bc;
  if (t->backing_refcount) {
    const kmtl_core_tex_shared_t *sh = (const kmtl_core_tex_shared_t *)t->backing_refcount;
    out_info->backing_id = (uint64_t)(uintptr_t)sh;
    out_info->backing_mips = sh->create_desc.mipmap_level_count ? sh->create_desc.mipmap_level_count : 1u;
    out_info->backing_layers = kmtl_texture_slice_count(&sh->create_desc);
    out_info->backing_depth =
        (sh->create_desc.texture_type == 7u) ? (sh->create_desc.depth ? sh->create_desc.depth : 1u) : 1u;
  } else {
    out_info->backing_id = handle;
    out_info->backing_mips = t->desc.mipmap_level_count ? t->desc.mipmap_level_count : 1u;
    out_info->backing_layers = kmtl_texture_slice_count(&t->desc);
    out_info->backing_depth = (t->desc.texture_type == 7u) ? (t->desc.depth ? t->desc.depth : 1u) : 1u;
  }
  return true;
}
