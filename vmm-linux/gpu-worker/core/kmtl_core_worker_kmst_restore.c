/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Transactional KMST v1 checkpoint restore materialization for kmtl_core_worker_t.
 */
#include "kmtl_core_worker_kmst_internal.h"

#include <stdlib.h>

typedef struct {
  uint64_t syn_id;
  uint32_t client_id;
  kmtl_core_tex_shared_t *sh;
  struct kmtl_texture_desc desc;
} rst_det_tex_t;

static kmtl_core_lib_blob_t *retain_rst_lib_blob(rst_lib_blob_t *arr,
                                                 size_t n,
                                                 const uint8_t sha[KMST_SHA256_LEN]) {
  rst_lib_blob_t *lb = kmst_rst_find_lib(arr, n, sha);
  if (!lb) return NULL;
  if (!lb->blob) {
    lb->blob = kmtl_core_lib_blob_create(lb->kind, lb->sha, lb->data, lb->len);
    if (!lb->blob) return NULL;
  }
  return kmtl_core_lib_blob_retain(lb->blob);
}

#define DEFINE_ALLOC_SLOT(FN_NAME, TYPE, FIELD, CAP_FIELD, INIT_CAP)            \
  static TYPE *FN_NAME(kmtl_core_worker_t *w) {                                 \
    for (size_t i = 0u; i < w->CAP_FIELD; i++) {                                \
      if (!w->FIELD[i].active) return &w->FIELD[i];                             \
    }                                                                           \
    size_t ncap = 0u;                                                           \
    TYPE *na = (TYPE *)kmtl_safe_grow_array(w->FIELD, w->CAP_FIELD, (INIT_CAP), \
                                            sizeof(TYPE), &ncap, true);         \
    if (!na) return NULL;                                                       \
    size_t idx = w->CAP_FIELD;                                                  \
    w->FIELD = na;                                                              \
    w->CAP_FIELD = ncap;                                                        \
    return &w->FIELD[idx];                                                      \
  }

DEFINE_ALLOC_SLOT(rst_alloc_client, kmtl_core_client_t, clients, clients_cap, 16u)
DEFINE_ALLOC_SLOT(rst_alloc_library, kmtl_core_library_t, libraries, libraries_cap, 16u)
DEFINE_ALLOC_SLOT(rst_alloc_function, kmtl_core_function_t, functions, functions_cap, 16u)
DEFINE_ALLOC_SLOT(rst_alloc_pipeline, kmtl_core_pipeline_t, pipelines, pipelines_cap, 16u)
DEFINE_ALLOC_SLOT(rst_alloc_queue, kmtl_core_queue_t, queues, queues_cap, 16u)
DEFINE_ALLOC_SLOT(rst_alloc_buffer, kmtl_core_buffer_t, buffers, buffers_cap, 32u)
DEFINE_ALLOC_SLOT(rst_alloc_texture, kmtl_core_texture_t, textures, textures_cap, 32u)
DEFINE_ALLOC_SLOT(rst_alloc_sampler, kmtl_core_sampler_t, samplers, samplers_cap, 16u)
DEFINE_ALLOC_SLOT(rst_alloc_ds, kmtl_core_depth_stencil_t, depth_stencils, depth_stencils_cap, 16u)
DEFINE_ALLOC_SLOT(rst_alloc_rpso, kmtl_core_render_pso_t, render_psos, render_psos_cap, 16u)
DEFINE_ALLOC_SLOT(rst_alloc_event, kmtl_core_event_t, events, events_cap, 16u)

static void bump_restored_handle(kmtl_core_worker_t *w, uint64_t h, bool is_buf) {
  const uint64_t gen_lim = UINT64_MAX - 2ULL;
  const uint64_t buf_lim = (uint64_t)(KMTL_CORE_PTR_TAG_BYTES - 1u);
  if (h < gen_lim && w->handles.next_handle <= h) w->handles.next_handle = h + 1ULL;
  if (is_buf && h < buf_lim && w->handles.next_buf_handle <= h) {
    w->handles.next_buf_handle = h + 1ULL;
  }
}

static bool rst_upload_tex_subs(kmtl_core_worker_t *w,
                                kmst_rd_t *r,
                                void *btex,
                                bool upload) {
  uint32_t nsubs = 0u;
  if (!kmst_r_u32(r, &nsubs)) return false;
  for (uint32_t sub = 0u; sub < nsubs; sub++) {
    uint32_t sl = 0u, mip = 0u, asp = 0u, sw = 0u, shh = 0u, sd = 0u;
    uint64_t bpr = 0ULL, bpi = 0ULL, dlen = 0ULL;
    uint8_t dkind = 0u;
    if (!kmst_r_u32(r, &sl) || !kmst_r_u32(r, &mip) || !kmst_r_u32(r, &asp) ||
        !kmst_r_u32(r, &sw) || !kmst_r_u32(r, &shh) || !kmst_r_u32(r, &sd) ||
        !kmst_r_u64(r, &bpr) || !kmst_r_u64(r, &bpi) ||
        !kmst_r_u8(r, &dkind) || !kmst_r_u64(r, &dlen)) {
      return false;
    }
    if (dkind == KMST_DATA_RAW) {
      const uint8_t *px = NULL;
      if (dlen > (uint64_t)(r->len - r->pos) || !kmst_r_slice(r, (size_t)dlen, &px)) return false;
      if (upload && btex) {
        kmtl_gpu_tex_xfer_t xfer = {
            .dir = KMTL_SYNC_HOST_TO_GPU,
            .aspect = asp, .slice = sl, .level = mip,
            .origin_x = 0u, .origin_y = 0u, .origin_z = 0u,
            .width = sw, .height = shh, .depth = sd,
            .bytes_per_row = bpr, .bytes_per_image = bpi,
            .host_ptr = (void *)px, .host_len = (size_t)dlen,
        };
        if (w->ops->tex_xfer(w->backend_ctx, btex, &xfer) != KMTL_OK) return false;
      }
    }
  }
  return true;
}

bool kmtl_core_kmst_restore(kmtl_core_worker_t *w,
                            uint32_t target_slot,
                            const uint8_t *blob,
                            size_t blob_len,
                            char *err_buf,
                            size_t err_cap) {
  if (err_buf && err_cap > 0u) err_buf[0] = '\0';
  if (!w || !blob || blob_len < sizeof(kmst_header_t)) {
    kmst_rst_set_err(err_buf, err_cap, "invalid KMST restore input");
    return false;
  }

  kmst_header_t hdr;
  kmst_sec_view_t secs[KMST_MAX_SECTIONS];
  uint32_t nsecs = 0u;
  if (!kmst_parse_blob(blob, blob_len, &hdr, secs, &nsecs)) {
    kmst_rst_set_err(err_buf, err_cap, "malformed KMST v1 blob");
    return false;
  }
  bool filter_slot = false;
  for (uint32_t si = 0u; si < nsecs; si++) {
    if (secs[si].type == KMST_SEC_SLOTS) filter_slot = true;
  }

  kmst_buf_shm_meta_t *bmetas = NULL;
  size_t bmeta_cnt = 0u;
  kmst_buf_va_meta_t *vmetas = NULL;
  size_t vmeta_cnt = 0u;
  uint64_t va_next_pf = KMTL_CORE_GUEST_VA_BASE;
  uint64_t slot_next_h = 0ULL;
  rst_lib_blob_t *lblobs = NULL;
  size_t lblob_cnt = 0u;
  rst_fn_spec_t *fspecs = NULL;
  size_t fspec_cnt = 0u;
  rst_iosurf_grant_t *igrants = NULL;
  size_t igrant_cnt = 0u;

  /* Transactional preflight BEFORE resetting live state! */
  if (!kmtl_core_kmst_preflight_all(w, target_slot, filter_slot, secs, nsecs, &bmetas, &bmeta_cnt, &vmetas,
                          &vmeta_cnt, &va_next_pf, &slot_next_h, &lblobs, &lblob_cnt, &fspecs,
                          &fspec_cnt, &igrants, &igrant_cnt, err_buf, err_cap)) {
    return false;
  }

  if (!kmtl_core_worker_reset_all(w)) {
    free(bmetas);
    free(vmetas);
    free(lblobs);
    free(fspecs);
    free(igrants);
    kmst_rst_set_err(err_buf, err_cap, "GPU quiesce failed on restore reset");
    return false;
  }

  if (hdr.next_handle > w->handles.next_handle && hdr.next_handle < UINT64_MAX) {
    w->handles.next_handle = hdr.next_handle;
  }
  if (slot_next_h > w->handles.next_handle && slot_next_h < UINT64_MAX) {
    w->handles.next_handle = slot_next_h;
  }
  if (va_next_pf > w->va_next && va_next_pf < KMTL_CORE_GUEST_VA_LIMIT) {
    w->va_next = va_next_pf;
  }

  uint64_t restore_gen_base = kmtl_random_u64() | (1ULL << 63);
  if (restore_gen_base == UINT64_MAX) restore_gen_base = (1ULL << 63) | 2ULL;

  rst_det_tex_t *dets = NULL;
  size_t det_cnt = 0u, det_cap = 0u;
  bool ok = true;

  /* Materialize Clients. */
  for (uint32_t si = 0u; si < nsecs && ok; si++) {
    if (secs[si].type != KMST_SEC_CLIENTS) continue;
    kmst_rd_t r;
    kmst_rd_init(&r, secs[si].data, secs[si].len);
    for (uint32_t k = 0u; k < secs[si].count; k++) {
      uint32_t cid = 0u, sid = 0u, sgen = 0u, cflags = 0u;
      uint64_t rsvd = 0ULL, comp_off = 0ULL, comp_len = 0ULL, comp_mask = 0ULL;
      uint32_t comp_sc = 0u;
      uint32_t comp_gen[KMTL_MAX_COMPLETION_SLOTS] = {0};
      if (!kmst_r_u32(&r, &cid) || !kmst_r_u32(&r, &sid) || !kmst_r_u32(&r, &sgen) ||
          !kmst_r_u32(&r, &cflags) || !kmst_r_u64(&r, &rsvd)) { ok = false; break; }
      bool has_cp = (cflags & 8u) != 0u;
      if (has_cp && (!kmst_r_u64(&r, &comp_off) || !kmst_r_u64(&r, &comp_len) ||
                     !kmst_r_u32(&r, &comp_sc) || !kmst_r_u64(&r, &comp_mask) ||
                     !kmst_r_bytes(&r, comp_gen, sizeof(comp_gen)))) {
        ok = false; break;
      }
      if ((cflags & 1u) != 0u || (filter_slot && sid != target_slot) || cid == 0u) continue;
      if (has_cp && !kmtl_shm_reserve(&w->shm_alloc, comp_off, comp_len)) { ok = false; break; }
      kmtl_core_client_t *cl = rst_alloc_client(w);
      if (!cl) { ok = false; break; }
      memset(cl, 0, sizeof(*cl));
      cl->active = true;
      cl->client_id = cid;
      cl->client_caps = ((cflags & 32u) ? KMTL_CLIENT_CAP_SHARED_OVERFLOW : 0ULL) |
                        ((cflags & 64u) ? KMTL_CLIENT_CAP_GUEST_DMABUF : 0ULL) |
                        ((cflags & 128u) ? KMTL_CLIENT_CAP_GPU_ADDRESS : 0ULL);
      cl->comp_shm_off = has_cp ? comp_off : 0ULL;
      cl->comp_len = has_cp ? comp_len : 0ULL;
      cl->comp_slot_count = has_cp ? comp_sc : 0u;
      cl->comp_used_mask = 0ULL;
      if (has_cp) memcpy(cl->comp_slot_gen, comp_gen, sizeof(comp_gen));
    }
  }

  static const uint32_t kMatOrder[] = {
      KMST_SEC_LIBRARIES,
      KMST_SEC_FUNCTIONS,
      KMST_SEC_COMPUTE_PSOS,
      KMST_SEC_QUEUES,
      KMST_SEC_BUFFERS,
      KMST_SEC_DISPLAY,
      KMST_SEC_SURFACES,
      KMST_SEC_TEXTURES,
      KMST_SEC_SAMPLERS,
      KMST_SEC_DEPTH_STENC,
      KMST_SEC_RENDER_PSOS,
      KMST_SEC_EVENTS,
      KMST_SEC_IOSURFACES,
  };

  for (size_t oi = 0u; oi < sizeof(kMatOrder) / sizeof(kMatOrder[0]) && ok; oi++) {
    uint32_t want = kMatOrder[oi];
    for (uint32_t si = 0u; si < nsecs && ok; si++) {
      if (secs[si].type != want) continue;
      kmst_rd_t r;
      kmst_rd_init(&r, secs[si].data, secs[si].len);

      if (want == KMST_SEC_LIBRARIES) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL;
          uint32_t cid = 0u;
          uint8_t sha[KMST_SHA256_LEN];
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_bytes(&r, sha, sizeof(sha))) {
            ok = false; break;
          }
          if (!kmtl_core_find_client(w, cid)) continue;
          kmtl_core_lib_blob_t *lblob = retain_rst_lib_blob(lblobs, lblob_cnt, sha);
          kmtl_core_library_t *slot = lblob ? rst_alloc_library(w) : NULL;
          if (!slot) { kmtl_core_lib_blob_release(lblob); ok = false; break; }
          *slot = (kmtl_core_library_t){.active = true, .handle = h, .client_id = cid, .lib_blob = lblob};
          bump_restored_handle(w, h, false);
        }
      } else if (want == KMST_SEC_FUNCTIONS) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL;
          uint32_t cid = 0u;
          uint8_t sha[KMST_SHA256_LEN];
          char name[KMTL_CORE_MAX_FN_NAME + 1u];
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_bytes(&r, sha, sizeof(sha)) ||
              !kmst_r_str_copy(&r, name, sizeof(name))) { ok = false; break; }
          if (!kmtl_core_find_client(w, cid)) continue;
          const rst_fn_spec_t *fs = kmst_rst_find_fn(fspecs, fspec_cnt, sha);
          kmtl_core_lib_blob_t *lblob =
              (fs && !kmst_rst_sha_is_zero(fs->lib_sha)) ? retain_rst_lib_blob(lblobs, lblob_cnt, fs->lib_sha) : NULL;
          uint8_t *copy = (fs && fs->payload_len) ? (uint8_t *)malloc(fs->payload_len) : NULL;
          if (!fs || (!kmst_rst_sha_is_zero(fs->lib_sha) && !lblob) || (fs->payload_len && !copy)) {
            kmtl_core_lib_blob_release(lblob); free(copy); ok = false; break;
          }
          if (fs->payload_len) memcpy(copy, fs->payload, fs->payload_len);
          kmtl_core_function_t *slot = rst_alloc_function(w);
          if (!slot) { kmtl_core_lib_blob_release(lblob); free(copy); ok = false; break; }
          memset(slot, 0, sizeof(*slot));
          slot->active = true;
          slot->handle = h;
          slot->client_id = cid;
          slot->lib_blob = lblob;
          slot->fn_type = (lblob && lblob->kind == KMST_LIB_SOURCE)
                              ? kmtl_core_detect_msl_fn_type(lblob->payload, lblob->payload_len, name)
                              : 3u;
          memcpy(slot->sha256, sha, KMST_SHA256_LEN);
          memcpy(slot->lib_sha256, fs->lib_sha, KMST_SHA256_LEN);
          snprintf(slot->name, sizeof(slot->name), "%s", name);
          slot->payload = copy;
          slot->payload_len = fs->payload_len;
          bump_restored_handle(w, h, false);
        }
      } else if (want == KMST_SEC_COMPUTE_PSOS) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL, max_tg = 0ULL, pflags = 0ULL;
          uint32_t cid = 0u;
          uint8_t fsha[KMST_SHA256_LEN];
          char name[KMTL_CORE_MAX_FN_NAME + 1u];
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_bytes(&r, fsha, sizeof(fsha)) ||
              !kmst_r_u64(&r, &max_tg) || !kmst_r_u64(&r, &pflags) ||
              !kmst_r_str_copy(&r, name, sizeof(name))) { ok = false; break; }
          if (!kmtl_core_find_client(w, cid)) continue;
          const rst_fn_spec_t *fs = kmst_rst_find_fn(fspecs, fspec_cnt, fsha);
          kmtl_core_lib_blob_t *lblob =
              (fs && !kmst_rst_sha_is_zero(fs->lib_sha)) ? retain_rst_lib_blob(lblobs, lblob_cnt, fs->lib_sha) : NULL;
          if (!fs || (!kmst_rst_sha_is_zero(fs->lib_sha) && !lblob)) {
            kmtl_core_lib_blob_release(lblob); ok = false; break;
          }
          kmtl_gpu_pso_desc_t pd = {
              .handle = h, .client_id = cid, .is_render = false,
              .artifact_format = KMTL_ARTIFACT_NULL,
              .artifact_ptr = fs->payload, .artifact_len = fs->payload_len,
              .lib_ptr = lblob ? lblob->payload : NULL,
              .lib_len = lblob ? lblob->payload_len : 0u,
              .lib_kind = lblob ? lblob->kind : 0u,
              .entry_name = name, .max_tg = (uint32_t)max_tg, .pso_flags = pflags,
          };
          void *bpso = NULL;
          if (w->ops->pso_create(w->backend_ctx, &pd, &bpso) != KMTL_OK) {
            kmtl_core_lib_blob_release(lblob); ok = false; break;
          }
          uint8_t *fn_copy = fs->payload_len ? (uint8_t *)malloc(fs->payload_len) : NULL;
          if (fs->payload_len && !fn_copy) {
            kmtl_core_lib_blob_release(lblob); w->ops->pso_destroy(w->backend_ctx, bpso);
            ok = false; break;
          }
          if (fs->payload_len) memcpy(fn_copy, fs->payload, fs->payload_len);
          kmtl_core_pipeline_t *slot = rst_alloc_pipeline(w);
          if (!slot) {
            kmtl_core_lib_blob_release(lblob); free(fn_copy);
            w->ops->pso_destroy(w->backend_ctx, bpso); ok = false; break;
          }
          memset(slot, 0, sizeof(*slot));
          slot->active = true;
          slot->handle = h;
          slot->client_id = cid;
          slot->lib_blob = lblob;
          memcpy(slot->fn_sha256, fsha, KMST_SHA256_LEN);
          memcpy(slot->lib_sha256, fs->lib_sha, KMST_SHA256_LEN);
          snprintf(slot->fn_name, sizeof(slot->fn_name), "%s", name);
          slot->fn_payload = fn_copy;
          slot->fn_payload_len = fs->payload_len;
          slot->max_tg = (uint32_t)max_tg;
          slot->pso_flags = pflags;
          slot->backend_pso = bpso;
          bump_restored_handle(w, h, false);
        }
      } else if (want == KMST_SEC_QUEUES) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL, sub = 0ULL, comp = 0ULL, ferr = 0ULL, st_ns = 0ULL, en_ns = 0ULL;
          uint32_t cid = 0u, cs_idx = 0u, cs_gen = 0u, ecnt = 0u;
          kmtl_core_seq_timing_t timings[64];
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_u32(&r, &cs_idx) ||
              !kmst_r_u32(&r, &cs_gen) || !kmst_r_u64(&r, &sub) || !kmst_r_u64(&r, &comp) ||
              !kmst_r_u64(&r, &ferr) || !kmst_r_u64(&r, &st_ns) || !kmst_r_u64(&r, &en_ns) ||
              !kmst_r_bytes(&r, timings, sizeof(timings)) || !kmst_r_u32(&r, &ecnt)) {
            ok = false; break;
          }
          for (uint32_t ei = 0u; ei < ecnt; ei++) {
            uint64_t eseq = 0ULL;
            char emsg[256];
            if (!kmst_r_u64(&r, &eseq) || !kmst_r_str_copy(&r, emsg, sizeof(emsg))) {
              ok = false; break;
            }
          }
          if (!ok) break;
          kmtl_core_client_t *cl = kmtl_core_find_client(w, cid);
          if (!cl) continue;
          kmtl_core_queue_t *slot = rst_alloc_queue(w);
          if (!slot) { ok = false; break; }
          memset(slot, 0, sizeof(*slot));
          slot->active = true;
          slot->handle = h;
          slot->client_id = cid;
          slot->comp_slot_idx = cs_idx;
          slot->comp_gen = cs_gen;
          slot->submitted_seq = sub;
          slot->completed_seq = comp;
          slot->last_start_ns = st_ns;
          slot->last_end_ns = en_ns;
          memcpy(slot->timings, timings, sizeof(timings));
          if (cs_idx != 0u) {
            cl->comp_used_mask |= (1ULL << (cs_idx - 1u));
            if (cl->comp_slot_gen[cs_idx - 1u] < cs_gen) cl->comp_slot_gen[cs_idx - 1u] = cs_gen;
          }
          bump_restored_handle(w, h, false);
        }
      } else if (want == KMST_SEC_BUFFERS) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL, opts = 0ULL, shm_off = 0ULL, aligned = 0ULL, req_len = 0ULL;
          uint64_t data_len = 0ULL;
          uint32_t cid = 0u, sid = 0u, is_priv = 0u;
          uint8_t dkind = 0u;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_u32(&r, &sid) ||
              !kmst_r_u32(&r, &is_priv) || !kmst_r_u64(&r, &opts) || !kmst_r_u64(&r, &shm_off) ||
              !kmst_r_u64(&r, &aligned) || !kmst_r_u64(&r, &req_len) ||
              !kmst_r_u8(&r, &dkind) || !kmst_r_u64(&r, &data_len)) {
            ok = false; break;
          }
          const uint8_t *raw_data = NULL;
          if (dkind == KMST_DATA_RAW && !kmst_r_slice(&r, (size_t)data_len, &raw_data)) {
            ok = false; break;
          }
          if ((filter_slot && sid != target_slot) || !kmtl_core_find_client(w, cid)) continue;
          uint64_t shm_len = 0ULL;
          if (!is_priv) {
            shm_len = aligned;
            for (size_t mi = 0u; mi < bmeta_cnt; mi++) {
              if (bmetas[mi].handle == h && bmetas[mi].client_id == cid &&
                  bmetas[mi].shm_len >= aligned) {
                shm_len = bmetas[mi].shm_len;
                break;
              }
            }
            if (!kmtl_shm_reserve(&w->shm_alloc, shm_off, shm_len)) { ok = false; break; }
          }
          uint64_t guest_va = 0ULL;
          for (size_t vi = 0u; vi < vmeta_cnt; vi++) {
            if (vmetas[vi].handle == h && vmetas[vi].client_id == cid) {
              guest_va = vmetas[vi].guest_va;
              break;
            }
          }
          if (guest_va != 0ULL) {
            kmtl_core_va_bump(w, guest_va, req_len);
          } else if (!kmtl_core_va_alloc(w, req_len ? req_len : aligned, &guest_va)) {
            ok = false; break;
          }
          kmtl_gpu_buf_desc_t bd = {
              .handle = h, .client_id = cid, .requested_len = req_len, .aligned_len = aligned,
              .resource_options = opts,
              .shm_offset = is_priv ? KMTL_SHM_OFFSET_NONE : shm_off,
              .shm_len = is_priv ? 0ULL : shm_len,
              .is_private = (is_priv != 0u), .dmabuf_fd = -1, .guest_va = guest_va,
          };
          void *bbuf = NULL;
          if (w->ops->buf_create(w->backend_ctx, &bd, &bbuf) != KMTL_OK) { ok = false; break; }
          if (is_priv && dkind == KMST_DATA_RAW && raw_data) {
            if (w->ops->buf_sync(w->backend_ctx, bbuf, KMTL_SYNC_HOST_TO_GPU, 0ULL, aligned,
                                 (void *)raw_data) != KMTL_OK) {
              w->ops->buf_destroy(w->backend_ctx, bbuf); ok = false; break;
            }
          }
          kmtl_core_buffer_t *slot = rst_alloc_buffer(w);
          if (!slot) { w->ops->buf_destroy(w->backend_ctx, bbuf); ok = false; break; }
          *slot = (kmtl_core_buffer_t){
              .active = true, .handle = h, .client_id = cid, .resource_options = opts,
              .shm_offset = bd.shm_offset, .shm_len = bd.shm_len,
              .aligned_len = aligned, .requested_len = req_len, .guest_va = guest_va,
              .gpu_write_gen = restore_gen_base, .is_private = (is_priv != 0u),
              .backend_buf = bbuf,
          };
          if (is_priv) w->vram_bytes_live += aligned;
          bump_restored_handle(w, h, true);
        }
      } else if (want == KMST_SEC_TEXTURES) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL;
          uint32_t cid = 0u, rflags = 0u;
          struct kmtl_texture_desc td;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_u32(&r, &rflags) ||
              !kmst_r_bytes(&r, &td, sizeof(td))) { ok = false; break; }
          if (!kmtl_core_find_client(w, cid)) {
            if (!rst_upload_tex_subs(w, &r, NULL, false)) { ok = false; break; }
            continue;
          }
          bool is_det = (rflags & KMST_TEX_FLAG_DETACH) != 0u;
          bool is_view = !is_det &&
                         ((rflags & KMST_TEX_FLAG_VIEW) != 0u ||
                          (td.flags & KMTL_TEX_DESC_FLAG_VIEW) != 0u);
          bool is_alias = !is_det && (rflags & KMST_TEX_FLAG_ALIAS) != 0u;
          bool is_a8 = ((rflags & KMST_TEX_FLAG_A8_SWIZZLE) != 0u) || (td.pixel_format == 1u);
          bool is_sw_bc = (rflags & KMST_TEX_FLAG_SW_BC_DECODED) != 0u;
          uint32_t bpp = kmtl_pixfmt_bytes_per_pixel(td.pixel_format);
          uint64_t total_bytes = 0ULL;
          void *btex = NULL;
          kmtl_core_tex_shared_t *sh = NULL;

          if (is_det) {
            if (!kmtl_texture_compute_total_bytes(&td, &bpp, &total_bytes)) { ok = false; break; }
            kmtl_gpu_tex_desc_t gtd = {
                .handle = h, .client_id = cid, .desc = td, .flags = td.flags,
                .grant_usage_mask = td.usage,
            };
            if (w->ops->tex_create(w->backend_ctx, &gtd, &btex) != KMTL_OK) { ok = false; break; }
            if (!rst_upload_tex_subs(w, &r, btex, true)) {
              w->ops->tex_destroy(w->backend_ctx, btex); ok = false; break;
            }
            sh = (kmtl_core_tex_shared_t *)calloc(1u, sizeof(*sh));
            if (!sh) { w->ops->tex_destroy(w->backend_ctx, btex); ok = false; break; }
            sh->backend_tex = btex;
            sh->root_handle = h;
            sh->root_client_id = cid;
            sh->ref_count = 1u;
            sh->vram_bytes = total_bytes;
            sh->create_desc = td;
            w->vram_bytes_live += total_bytes;
            if (det_cnt == det_cap) {
              size_t ncap = 0u;
              rst_det_tex_t *nd = (rst_det_tex_t *)kmtl_safe_grow_array(
                  dets, det_cap, 8u, sizeof(*nd), &ncap, false);
              if (!nd) { kmtl_core_iosurf_drop_cb(sh, w); ok = false; break; }
              dets = nd;
              det_cap = ncap;
            }
            dets[det_cnt++] = (rst_det_tex_t){.syn_id = h, .client_id = cid, .sh = sh, .desc = td};
            continue;
          }

          if (is_view) {
            void *p_btex = NULL;
            uint32_t lookup_cid = is_alias ? 0u : cid;
            kmtl_core_texture_t *par = kmtl_core_find_texture(w, td.parent_handle, lookup_cid);
            if (par && par->backing_refcount) {
              sh = (kmtl_core_tex_shared_t *)par->backing_refcount;
              p_btex = sh->backend_tex;
            } else {
              for (size_t di = 0u; di < det_cnt; di++) {
                if (dets[di].syn_id == td.parent_handle &&
                    (lookup_cid == 0u || dets[di].client_id == lookup_cid)) {
                  sh = dets[di].sh;
                  p_btex = sh->backend_tex;
                  break;
                }
              }
            }
            if (!sh || !kmtl_texture_validate_view_desc(&sh->create_desc, &td)) { ok = false; break; }
            total_bytes = sh->vram_bytes;
            td.flags |= KMTL_TEX_DESC_FLAG_VIEW;
            kmtl_gpu_tex_desc_t vgtd = {
                .handle = h, .client_id = cid, .desc = td, .flags = td.flags,
                .is_alias = true, .is_iosurf_import = is_alias, .parent_handle = sh->root_handle,
                .grant_usage_mask = td.usage, .parent_backend_tex = p_btex,
            };
            if (w->ops->tex_create(w->backend_ctx, &vgtd, &btex) != KMTL_OK) { ok = false; break; }
            sh->ref_count++;
            if (!rst_upload_tex_subs(w, &r, NULL, false)) {
              if (btex != sh->backend_tex) w->ops->tex_destroy(w->backend_ctx, btex);
              kmtl_core_iosurf_drop_cb(sh, w); ok = false; break;
            }
          } else if (is_alias) {
            kmtl_core_texture_t *par = kmtl_core_find_texture(w, td.parent_handle, 0u);
            if (par && par->backing_refcount) {
              sh = (kmtl_core_tex_shared_t *)par->backing_refcount;
            } else {
              for (size_t di = 0u; di < det_cnt; di++) {
                if (dets[di].syn_id == td.parent_handle) {
                  sh = dets[di].sh;
                  break;
                }
              }
            }
            if (!sh) { ok = false; break; }
            total_bytes = sh->vram_bytes;
            kmtl_gpu_tex_desc_t agtd = {
                .handle = h, .client_id = cid, .desc = td, .flags = td.flags,
                .is_alias = true, .is_iosurf_import = true, .parent_handle = sh->root_handle,
                .grant_usage_mask = td.usage, .parent_backend_tex = sh->backend_tex,
            };
            if (w->ops->tex_create(w->backend_ctx, &agtd, &btex) != KMTL_OK) { ok = false; break; }
            sh->ref_count++;
            if (!rst_upload_tex_subs(w, &r, NULL, false)) {
              if (btex != sh->backend_tex) w->ops->tex_destroy(w->backend_ctx, btex);
              kmtl_core_iosurf_drop_cb(sh, w); ok = false; break;
            }
          } else {
            if (!kmtl_texture_compute_total_bytes(&td, &bpp, &total_bytes)) { ok = false; break; }
            kmtl_gpu_tex_desc_t gtd = {
                .handle = h, .client_id = cid, .desc = td, .flags = td.flags,
                .grant_usage_mask = td.usage,
            };
            if (w->ops->tex_create(w->backend_ctx, &gtd, &btex) != KMTL_OK) { ok = false; break; }
            sh = (kmtl_core_tex_shared_t *)calloc(1u, sizeof(*sh));
            if (!sh) { w->ops->tex_destroy(w->backend_ctx, btex); ok = false; break; }
            sh->backend_tex = btex;
            sh->root_handle = h;
            sh->root_client_id = cid;
            sh->ref_count = 1u;
            sh->vram_bytes = total_bytes;
            sh->create_desc = td;
            w->vram_bytes_live += total_bytes;
            if (!rst_upload_tex_subs(w, &r, btex, true)) {
              kmtl_core_iosurf_drop_cb(sh, w); ok = false; break;
            }
          }

          kmtl_core_texture_t *slot = rst_alloc_texture(w);
          if (!slot) {
            if (btex && btex != sh->backend_tex) w->ops->tex_destroy(w->backend_ctx, btex);
            kmtl_core_iosurf_drop_cb(sh, w); ok = false; break;
          }
          *slot = (kmtl_core_texture_t){
              .active = true, .handle = h, .client_id = cid, .desc = td, .flags = td.flags,
              .grant_usage_mask = td.usage,
              .abs_base_level = is_view ? td.base_level : 0u,
              .abs_base_slice = is_view ? td.base_slice : 0u,
              .bpp = bpp, .total_bytes = total_bytes,
              .is_alias = is_alias || is_view, .is_view = is_view,
              .is_iosurf_import = is_alias,
              .is_a8 = is_a8, .is_sw_bc = is_sw_bc,
              .alias_parent_handle = (is_alias || is_view) ? sh->root_handle : 0ULL,
              .backend_tex = btex, .backing_refcount = (uint32_t *)sh,
          };
          bump_restored_handle(w, h, false);
        }
      } else if (want == KMST_SEC_SAMPLERS) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL;
          uint32_t cid = 0u;
          struct kmtl_sampler_desc sd;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_bytes(&r, &sd, sizeof(sd))) {
            ok = false; break;
          }
          if (!kmtl_core_find_client(w, cid)) continue;
          void *bsamp = NULL;
          if (kmtl_gpu_backend_ops_has_sampler(w->ops) &&
              w->ops->sampler_create(w->backend_ctx, h, cid, &sd, &bsamp) != KMTL_OK) {
            ok = false; break;
          }
          kmtl_core_sampler_t *slot = rst_alloc_sampler(w);
          if (!slot) {
            if (bsamp && kmtl_gpu_backend_ops_has_sampler(w->ops)) {
              w->ops->sampler_destroy(w->backend_ctx, bsamp);
            }
            ok = false; break;
          }
          *slot = (kmtl_core_sampler_t){
              .active = true, .handle = h, .client_id = cid, .desc = sd, .backend_sampler = bsamp};
          bump_restored_handle(w, h, false);
        }
      } else if (want == KMST_SEC_DEPTH_STENC) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL;
          uint32_t cid = 0u;
          struct kmtl_depth_stencil_desc dd;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_bytes(&r, &dd, sizeof(dd))) {
            ok = false; break;
          }
          if (!kmtl_core_find_client(w, cid)) continue;
          void *bds = NULL;
          if (kmtl_gpu_backend_ops_has_ds(w->ops) &&
              w->ops->ds_create(w->backend_ctx, h, cid, &dd, &bds) != KMTL_OK) {
            ok = false; break;
          }
          kmtl_core_depth_stencil_t *slot = rst_alloc_ds(w);
          if (!slot) {
            if (bds && kmtl_gpu_backend_ops_has_ds(w->ops)) {
              w->ops->ds_destroy(w->backend_ctx, bds);
            }
            ok = false; break;
          }
          *slot = (kmtl_core_depth_stencil_t){
              .active = true, .handle = h, .client_id = cid, .desc = dd, .backend_ds = bds};
          bump_restored_handle(w, h, false);
        }
      } else if (want == KMST_SEC_RENDER_PSOS) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL, dlen = 0ULL;
          uint32_t cid = 0u;
          uint8_t vsha[KMST_SHA256_LEN], fsha[KMST_SHA256_LEN], has_f = 0u;
          const uint8_t *dp = NULL;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) ||
              !kmst_r_bytes(&r, vsha, sizeof(vsha)) || !kmst_r_u8(&r, &has_f) ||
              !kmst_r_bytes(&r, fsha, sizeof(fsha)) || !kmst_r_u64(&r, &dlen) ||
              !kmst_r_slice(&r, (size_t)dlen, &dp)) { ok = false; break; }
          if (!kmtl_core_find_client(w, cid)) continue;
          const rst_fn_spec_t *vfs = kmst_rst_find_fn(fspecs, fspec_cnt, vsha);
          const rst_fn_spec_t *ffs = has_f ? kmst_rst_find_fn(fspecs, fspec_cnt, fsha) : NULL;
          kmtl_core_lib_blob_t *vlb =
              (vfs && !kmst_rst_sha_is_zero(vfs->lib_sha)) ? retain_rst_lib_blob(lblobs, lblob_cnt, vfs->lib_sha) : NULL;
          kmtl_core_lib_blob_t *flb =
              (ffs && !kmst_rst_sha_is_zero(ffs->lib_sha)) ? retain_rst_lib_blob(lblobs, lblob_cnt, ffs->lib_sha) : NULL;
          if (!vfs || (has_f && !ffs) || (!kmst_rst_sha_is_zero(vfs->lib_sha) && !vlb) ||
              (ffs && !kmst_rst_sha_is_zero(ffs->lib_sha) && !flb)) {
            kmtl_core_lib_blob_release(vlb); kmtl_core_lib_blob_release(flb);
            ok = false; break;
          }
          void *bpso = NULL;
          int32_t prc = KMTL_OK;
          kmtl_gpu_pso_desc_t pd = {
              .handle = h, .client_id = cid, .is_render = true,
              .artifact_format = KMTL_ARTIFACT_NULL,
              .artifact_ptr = vfs->payload, .artifact_len = vfs->payload_len,
              .lib_ptr = vlb ? vlb->payload : NULL, .lib_len = vlb ? vlb->payload_len : 0u,
              .lib_kind = vlb ? vlb->kind : 0u, .entry_name = vfs->name,
              .render_desc_ptr = dp, .render_desc_len = (size_t)dlen,
          };
          kmtl_gpu_pso_desc_t fpd;
          memset(&fpd, 0, sizeof(fpd));
          if (ffs) {
            fpd.handle = h;
            fpd.client_id = cid;
            fpd.is_render = true;
            fpd.artifact_format = KMTL_ARTIFACT_NULL;
            fpd.artifact_ptr = ffs->payload;
            fpd.artifact_len = ffs->payload_len;
            fpd.lib_ptr = flb ? flb->payload : NULL;
            fpd.lib_len = flb ? flb->payload_len : 0u;
            fpd.lib_kind = flb ? flb->kind : 0u;
            fpd.entry_name = ffs->name;
            fpd.render_desc_ptr = dp;
            fpd.render_desc_len = (size_t)dlen;
          }
          if (kmtl_gpu_backend_ops_has_render_pso_create(w->ops)) {
            prc = w->ops->render_pso_create(w->backend_ctx, &pd, ffs ? &fpd : NULL, dp,
                                            (size_t)dlen, &bpso);
          } else {
            prc = w->ops->pso_create(w->backend_ctx, &pd, &bpso);
          }
          if (prc != KMTL_OK) {
            kmtl_core_lib_blob_release(vlb); kmtl_core_lib_blob_release(flb);
            ok = false; break;
          }
          uint8_t *copy = dlen ? (uint8_t *)malloc((size_t)dlen) : NULL;
          uint8_t *vcopy = vfs->payload_len ? (uint8_t *)malloc(vfs->payload_len) : NULL;
          uint8_t *fcopy = (ffs && ffs->payload_len) ? (uint8_t *)malloc(ffs->payload_len) : NULL;
          if ((dlen && !copy) || (vfs->payload_len && !vcopy) ||
              (ffs && ffs->payload_len && !fcopy)) {
            kmtl_core_lib_blob_release(vlb); kmtl_core_lib_blob_release(flb);
            free(copy); free(vcopy); free(fcopy);
            w->ops->pso_destroy(w->backend_ctx, bpso); ok = false; break;
          }
          if (dlen) memcpy(copy, dp, (size_t)dlen);
          if (vfs->payload_len) memcpy(vcopy, vfs->payload, vfs->payload_len);
          if (ffs && ffs->payload_len) memcpy(fcopy, ffs->payload, ffs->payload_len);
          kmtl_core_render_pso_t *slot = rst_alloc_rpso(w);
          if (!slot) {
            kmtl_core_lib_blob_release(vlb); kmtl_core_lib_blob_release(flb);
            free(copy); free(vcopy); free(fcopy);
            w->ops->pso_destroy(w->backend_ctx, bpso); ok = false; break;
          }
          memset(slot, 0, sizeof(*slot));
          slot->active = true;
          slot->handle = h;
          slot->client_id = cid;
          slot->vtx_lib_blob = vlb;
          memcpy(slot->vtx_sha256, vsha, KMST_SHA256_LEN);
          memcpy(slot->vtx_lib_sha256, vfs->lib_sha, KMST_SHA256_LEN);
          snprintf(slot->vtx_name, sizeof(slot->vtx_name), "%s", vfs->name);
          slot->vtx_payload = vcopy;
          slot->vtx_payload_len = vfs->payload_len;
          slot->has_frag = (has_f != 0u);
          if (ffs) {
            slot->frag_lib_blob = flb;
            memcpy(slot->frag_sha256, fsha, KMST_SHA256_LEN);
            memcpy(slot->frag_lib_sha256, ffs->lib_sha, KMST_SHA256_LEN);
            snprintf(slot->frag_name, sizeof(slot->frag_name), "%s", ffs->name);
            slot->frag_payload = fcopy;
            slot->frag_payload_len = ffs->payload_len;
          }
          slot->desc_payload = copy;
          slot->desc_len = (size_t)dlen;
          slot->backend_pso = bpso;
          bump_restored_handle(w, h, false);
        }
      } else if (want == KMST_SEC_DISPLAY) {
        if (secs[si].count >= 1u) {
          uint32_t has_disp = 0u, bw = 0u, bh = 0u, ww = 0u, wh = 0u, sm = 0u;
          uint64_t pseq = 0ULL;
          if (!kmst_r_u32(&r, &has_disp) || !kmst_r_u32(&r, &bw) || !kmst_r_u32(&r, &bh) ||
              !kmst_r_u32(&r, &ww) || !kmst_r_u32(&r, &wh) || !kmst_r_u32(&r, &sm) ||
              !kmst_r_u64(&r, &pseq)) { ok = false; break; }
          if (has_disp && !w->has_display) {
            w->has_display = true;
            w->dev_info.feature_flags |= KMTL_FEAT_DISPLAY;
            if (ww >= KMTL_DISPLAY_MIN_DIM && ww <= KMTL_SURFACE_MAX_DIM) w->display_width = ww;
            if (wh >= KMTL_DISPLAY_MIN_DIM && wh <= KMTL_SURFACE_MAX_DIM) w->display_height = wh;
          }
          if (pseq > w->display_present_seq) w->display_present_seq = pseq;
        }
      } else if (want == KMST_SEC_SURFACES) {
        if (secs[si].count > 0u && !w->surfaces_init) {
          w->surfaces_init = kmtl_surface_table_init(&w->surfaces, NULL);
          if (!w->surfaces_init) { ok = false; break; }
          kmtl_surface_table_set_quota(&w->surfaces, KMTL_MAX_SURFACES_PER_CLIENT);
        }
        for (uint32_t k = 0u; k < secs[si].count && ok; k++) {
          kmtl_surface_t srec;
          memset(&srec, 0, sizeof(srec));
          uint32_t sflags = 0u;
          if (!kmst_r_u64(&r, &srec.handle) || !kmst_r_u32(&r, &srec.client_id) ||
              !kmst_r_u32(&r, &srec.width) || !kmst_r_u32(&r, &srec.height) ||
              !kmst_r_u32(&r, &srec.pixel_format) || !kmst_r_u32(&r, &srec.drawable_count) ||
              !kmst_r_u32(&r, &sflags) || !kmst_r_u32(&r, &srec.generation) ||
              !kmst_r_u64(&r, &srec.next_drawable_id) || !kmst_r_u32(&r, &srec.cursor)) {
            ok = false; break;
          }
          srec.framebuffer_only = (sflags & 1u) != 0u;
          srec.display_sync = (sflags & 2u) != 0u;
          bool belongs = (kmtl_core_find_client(w, srec.client_id) != NULL);
          for (uint32_t d = 0u; d < srec.drawable_count && ok; d++) {
            if (!kmst_r_u64(&r, &srec.slots[d].tex_handle) ||
                !kmst_r_u64(&r, &srec.slots[d].drawable_id) ||
                !kmst_r_u32(&r, &srec.slots[d].state) ||
                !kmst_r_u32(&r, &srec.slots[d].generation)) { ok = false; break; }
            if (!belongs) {
              if (!rst_upload_tex_subs(w, &r, NULL, false)) { ok = false; break; }
              continue;
            }
            kmtl_core_texture_t *stex = NULL;
            if (!kmtl_core_alloc_surface_drawable_tex(w, srec.client_id, srec.slots[d].tex_handle,
                                                      srec.width, srec.height, srec.pixel_format,
                                                      srec.framebuffer_only, &stex) || !stex) {
              ok = false; break;
            }
            if (!rst_upload_tex_subs(w, &r, stex->backend_tex, true)) { ok = false; break; }
            bump_restored_handle(w, srec.slots[d].tex_handle, false);
          }
          if (!ok || !belongs) continue;
          if (kmtl_gpu_backend_ops_has_surface(w->ops)) {
            struct kmtl_surface_desc sd;
            memset(&sd, 0, sizeof(sd));
            sd.width = srec.width;
            sd.height = srec.height;
            sd.pixel_format = srec.pixel_format;
            sd.drawable_count = srec.drawable_count;
            sd.flags = (srec.framebuffer_only ? KMTL_SURFACE_FLAG_FRAMEBUFFER_ONLY : 0u) |
                       (srec.display_sync ? KMTL_SURFACE_FLAG_DISPLAY_SYNC : 0u);
            struct kmtl_surface_info binfo;
            memset(&binfo, 0, sizeof(binfo));
            void *bsurf = NULL;
            if (w->ops->surface_create(w->backend_ctx, srec.handle, srec.client_id, &sd, &binfo,
                                       &bsurf) != KMTL_OK) {
              ok = false; break;
            }
            srec.user_data = bsurf;
          }
          if (!kmtl_surface_restore(&w->surfaces, &srec)) {
            if (srec.user_data && kmtl_gpu_backend_ops_has_surface(w->ops)) {
              w->ops->surface_destroy(w->backend_ctx, srec.user_data);
            }
            ok = false; break;
          }
          bump_restored_handle(w, srec.handle, false);
        }
      } else if (want == KMST_SEC_EVENTS) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL, sval = 0ULL;
          uint32_t cid = 0u;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_u64(&r, &sval)) {
            ok = false; break;
          }
          if (!kmtl_core_find_client(w, cid)) continue;
          kmtl_core_event_t *slot = rst_alloc_event(w);
          if (!slot) { ok = false; break; }
          *slot = (kmtl_core_event_t){
              .active = true, .handle = h, .client_id = cid, .signaled_value = sval};
          bump_restored_handle(w, h, false);
        }
      } else if (want == KMST_SEC_IOSURFACES) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint8_t tok[KMTL_IOSURFACE_TOKEN_LEN];
          uint64_t canon_h = 0ULL;
          uint32_t bpr = 0u, flags = 0u, hcnt = 0u;
          if (!kmst_r_bytes(&r, tok, sizeof(tok)) || !kmst_r_u64(&r, &canon_h) ||
              !kmst_r_u32(&r, &bpr) || !kmst_r_u32(&r, &flags) || !kmst_r_u32(&r, &hcnt)) {
            ok = false; break;
          }
          kido_vk_iosurf_holder_t *hlist =
              (kido_vk_iosurf_holder_t *)malloc((size_t)hcnt * sizeof(*hlist));
          if (!hlist) { ok = false; break; }
          for (uint32_t j = 0u; j < hcnt; j++) {
            if (!kmst_r_u64(&r, &hlist[j].handle) || !kmst_r_u32(&r, &hlist[j].client_id)) {
              ok = false; break;
            }
          }
          if (ok) {
            kmtl_core_texture_t *ct = kmtl_core_find_texture(w, canon_h, 0u);
            kmtl_core_tex_shared_t *csh =
                (ct && ct->backing_refcount) ? (kmtl_core_tex_shared_t *)ct->backing_refcount : NULL;
            const struct kmtl_texture_desc *cdesc = ct ? &ct->desc : NULL;
            uint32_t c_bl = ct ? ct->abs_base_level : 0u;
            uint32_t c_bs = ct ? ct->abs_base_slice : 0u;
            uint32_t c_usage = ct ? (ct->grant_usage_mask ? ct->grant_usage_mask : ct->desc.usage) : 0u;
            if (!csh) {
              for (size_t di = 0u; di < det_cnt; di++) {
                if (dets[di].syn_id == canon_h && dets[di].sh) {
                  csh = dets[di].sh;
                  cdesc = &dets[di].desc;
                  c_usage = dets[di].desc.usage;
                  break;
                }
              }
            }
            if (csh && cdesc) {
              uint32_t live_hcnt = 0u;
              for (uint32_t j = 0u; j < hcnt; j++) {
                kmtl_core_texture_t *ht =
                    kmtl_core_find_texture(w, hlist[j].handle, hlist[j].client_id);
                if (ht && ht->backing_refcount == (uint32_t *)csh) {
                  hlist[live_hcnt++] = hlist[j];
                }
              }
              if (live_hcnt > 0u) {
                const rst_iosurf_grant_t *ig = kmst_rst_find_igrant(igrants, igrant_cnt, tok);
                kido_vk_iosurf_meta_t meta;
                memset(&meta, 0, sizeof(meta));
                meta.width = ig ? ig->width : cdesc->width;
                meta.height = ig ? ig->height : cdesc->height;
                meta.depth = ig ? ig->depth : cdesc->depth;
                meta.mip_levels = ig ? ig->mip_levels
                                     : (cdesc->mipmap_level_count ? cdesc->mipmap_level_count : 1u);
                meta.sample_count = cdesc->sample_count ? cdesc->sample_count : 1u;
                meta.array_length = ig ? ig->array_length
                                       : (cdesc->array_length ? cdesc->array_length : 1u);
                meta.pixel_format = ig ? ig->pixel_format : cdesc->pixel_format;
                meta.bytes_per_row = bpr;
                meta.texture_type = ig ? ig->texture_type : cdesc->texture_type;
                meta.storage_mode = cdesc->storage_mode;
                meta.usage = ig ? ig->usage : c_usage;
                meta.flags = flags;
                meta.base_level = ig ? ig->base_level : c_bl;
                meta.level_count = ig ? ig->level_count
                                      : (cdesc->level_count ? cdesc->level_count : meta.mip_levels);
                meta.base_slice = ig ? ig->base_slice : c_bs;
                meta.slice_count = ig ? ig->slice_count
                                      : (cdesc->slice_count ? cdesc->slice_count : kmtl_texture_slice_count(cdesc));
                bool took_ref = false;
                if (kido_vk_iosurf_restore_entry(&w->iosurfaces, tok, csh, &meta,
                                                 hlist, (size_t)live_hcnt, &took_ref) != KMTL_OK) {
                  ok = false;
                } else if (took_ref) {
                  csh->ref_count++;
                }
              }
            }
          }
          free(hlist);
        }
      }
    }
  }

  /* Release temporary extra reference held by dets[] now that views hold their own refs. */
  for (size_t di = 0u; di < det_cnt; di++) {
    kmtl_core_iosurf_drop_cb(dets[di].sh, w);
  }
  free(dets);
  for (size_t i = 0u; i < lblob_cnt; i++) {
    kmtl_core_lib_blob_release(lblobs[i].blob);
  }
  free(bmetas);
  free(vmetas);
  free(lblobs);
  free(fspecs);
  free(igrants);

  if (!ok) {
    kmtl_core_worker_reset_all(w);
    kmst_rst_set_err(err_buf, err_cap, "KMST restore failed during materialization");
    return false;
  }
  w->core_stats.kmst_restores++;
  return true;
}

uint64_t kmtl_core_count_live_objects(const kmtl_core_worker_t *w) {
  if (!w) return 0ULL;
  uint64_t n = 0ULL;
  for (size_t i = 0u; i < w->queues_cap; i++) if (w->queues[i].active) n++;
  for (size_t i = 0u; i < w->buffers_cap; i++) if (w->buffers[i].active) n++;
  for (size_t i = 0u; i < w->textures_cap; i++) if (w->textures[i].active) n++;
  for (size_t i = 0u; i < w->libraries_cap; i++) if (w->libraries[i].active) n++;
  for (size_t i = 0u; i < w->functions_cap; i++) if (w->functions[i].active) n++;
  for (size_t i = 0u; i < w->pipelines_cap; i++) if (w->pipelines[i].active) n++;
  for (size_t i = 0u; i < w->render_psos_cap; i++) if (w->render_psos[i].active) n++;
  for (size_t i = 0u; i < w->samplers_cap; i++) if (w->samplers[i].active) n++;
  for (size_t i = 0u; i < w->depth_stencils_cap; i++) if (w->depth_stencils[i].active) n++;
  for (size_t i = 0u; i < w->events_cap; i++) if (w->events[i].active) n++;
  if (w->surfaces_init) n += (uint64_t)w->surfaces.count;
  return n;
}
