/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Canonical KMST v1 checkpoint serialization for kmtl_core_worker_t.
 * Serializes sections 2..17 plus canonicalized core metadata sections 102
 * (KMST_SEC_BUF_SHM_META), 103 (KMST_SEC_SLOT_NEXT_HANDLE), and 105
 * (KMST_SEC_GPU_VA_META). Refuses checkpointing while unserializable
 * guest-dmabuf buffers or acceleration structures are active.
 */
#include "kmtl_core_worker.h"

#include <stdlib.h>
#include <string.h>

static bool save_lib_blob_push(const kmtl_core_lib_blob_t ***arr,
                               size_t *cnt,
                               size_t *cap,
                               const kmtl_core_lib_blob_t *lb) {
  if (!lb) return true;
  for (size_t i = 0u; i < *cnt; i++) {
    if (memcmp((*arr)[i]->sha256, lb->sha256, KMST_SHA256_LEN) == 0) return true;
  }
  if (*cnt == *cap) {
    size_t ncap = 0u;
    const kmtl_core_lib_blob_t **na = (const kmtl_core_lib_blob_t **)kmtl_safe_grow_array(
        (void *)*arr, *cap, 16u, sizeof(*na), &ncap, false);
    if (!na) return false;
    *arr = na;
    *cap = ncap;
  }
  (*arr)[(*cnt)++] = lb;
  return true;
}

typedef struct {
  const uint8_t *sha;
  const uint8_t *lib_sha;
  const char *name;
  const uint8_t *payload;
  size_t payload_len;
} save_fn_spec_ref_t;

static bool save_fn_spec_seen(const save_fn_spec_ref_t *arr,
                              size_t cnt,
                              const uint8_t sha[KMST_SHA256_LEN]) {
  for (size_t i = 0u; i < cnt; i++) {
    if (memcmp(arr[i].sha, sha, KMST_SHA256_LEN) == 0) return true;
  }
  return false;
}

static bool save_fn_spec_push(save_fn_spec_ref_t **arr,
                              size_t *cnt,
                              size_t *cap,
                              const uint8_t sha[KMST_SHA256_LEN],
                              const uint8_t lib_sha[KMST_SHA256_LEN],
                              const char *name,
                              const uint8_t *payload,
                              size_t payload_len) {
  if (save_fn_spec_seen(*arr, *cnt, sha)) return true;
  if (*cnt == *cap) {
    size_t ncap = 0u;
    save_fn_spec_ref_t *na = (save_fn_spec_ref_t *)kmtl_safe_grow_array(
        *arr, *cap, 16u, sizeof(*na), &ncap, false);
    if (!na) return false;
    *arr = na;
    *cap = ncap;
  }
  (*arr)[(*cnt)++] = (save_fn_spec_ref_t){
      .sha = sha,
      .lib_sha = lib_sha,
      .name = name,
      .payload = payload,
      .payload_len = payload_len,
  };
  return true;
}

static uint64_t find_canonical_root_for_backing(const kmtl_core_worker_t *w, const void *bk) {
  if (!w || !bk) return 0ULL;
  const kmtl_core_tex_shared_t *sh = (const kmtl_core_tex_shared_t *)bk;
  if (sh->root_handle != 0ULL) {
    for (size_t i = 0u; i < w->textures_cap; i++) {
      const kmtl_core_texture_t *t = &w->textures[i];
      if (!t->active || t->is_view || t->is_iosurf_import || t->is_surface_drawable) continue;
      if (t->handle == sh->root_handle && t->backing_refcount == bk &&
          !kmtl_core_tex_owned_by_surface(w, t->handle)) {
        return t->handle;
      }
    }
  }
  for (size_t i = 0u; i < w->textures_cap; i++) {
    const kmtl_core_texture_t *t = &w->textures[i];
    if (!t->active || t->is_view || t->is_iosurf_import || t->is_surface_drawable) continue;
    if (kmtl_core_tex_owned_by_surface(w, t->handle)) continue;
    if (t->backing_refcount == bk) return t->handle;
  }
  return 0ULL;
}

typedef struct {
  const kmtl_core_tex_shared_t *sh;
  uint64_t syn_id;
  uint32_t owner_cid;
  const kmtl_core_texture_t *sample_view;
} save_det_parent_t;

int32_t kmtl_core_kmst_save(kmtl_core_worker_t *w,
                            uint32_t slot_id,
                            uint32_t slot_gen,
                            bool allow_graphics,
                            uint64_t drain_timeout_ms,
                            uint64_t max_blob_bytes,
                            kmst_buf_t *out_blob) {
  if (!w || !out_blob) return KMTL_ERR_INVAL;
  uint64_t timeout_ms = drain_timeout_ms ? drain_timeout_ms : w->quotas.drain_timeout_ms;
  int32_t drc = w->ops->quiesce_drain(w->backend_ctx, timeout_ms);
  if (drc != KMTL_OK) return drc;

  for (size_t i = 0u; i < w->accels_cap; i++) {
    if (w->accels[i].active) return KMTL_ERR_BUSY;
  }
  for (size_t i = 0u; i < w->buffers_cap; i++) {
    if (w->buffers[i].active && w->buffers[i].is_guest_dmabuf) return KMTL_ERR_BUSY;
  }

  kmst_buf_t secs;
  kmst_buf_init(&secs);
  uint32_t sec_count = 0u;
  bool ok = true;

  /* KMST_SEC_CLIENTS (bit 1 = allow_graphics, bit 3 = has_comp_page,
   * bit 5 = shared_overflow, bit 6 = guest_dmabuf, bit 7 = gpu_address). */
  if (ok) {
    kmst_buf_t s;
    kmst_buf_init(&s);
    uint32_t cnt = 0u;
    for (size_t i = 0u; i < w->clients_cap && ok; i++) {
      const kmtl_core_client_t *c = &w->clients[i];
      if (!c->active) continue;
      bool has_cp = (c->comp_len > 0ULL && c->comp_slot_count > 0u);
      uint32_t cflags = (allow_graphics ? 2u : 0u) | (has_cp ? 8u : 0u) |
                        ((c->client_caps & KMTL_CLIENT_CAP_SHARED_OVERFLOW) ? 32u : 0u) |
                        ((c->client_caps & KMTL_CLIENT_CAP_GUEST_DMABUF) ? 64u : 0u) |
                        ((c->client_caps & KMTL_CLIENT_CAP_GPU_ADDRESS) ? 128u : 0u);
      ok = kmst_w_u32(&s, c->client_id) &&
           kmst_w_u32(&s, slot_id) &&
           kmst_w_u32(&s, slot_gen) &&
           kmst_w_u32(&s, cflags) &&
           kmst_w_u64(&s, 0ULL);
      if (ok && has_cp) {
        ok = kmst_w_u64(&s, c->comp_shm_off) &&
             kmst_w_u64(&s, c->comp_len) &&
             kmst_w_u32(&s, c->comp_slot_count) &&
             kmst_w_u64(&s, c->comp_used_mask) &&
             kmst_w_bytes(&s, c->comp_slot_gen, sizeof(c->comp_slot_gen));
      }
      cnt++;
    }
    if (ok) ok = kmst_append_sec(&secs, KMST_SEC_CLIENTS, cnt, &s, &sec_count);
    kmst_buf_free(&s);
  }

  /* KMST_SEC_LIB_BLOBS */
  if (ok) {
    const kmtl_core_lib_blob_t **lrefs = NULL;
    size_t lref_cnt = 0u, lref_cap = 0u;
    for (size_t i = 0u; i < w->libraries_cap && ok; i++) {
      if (w->libraries[i].active) {
        ok = save_lib_blob_push(&lrefs, &lref_cnt, &lref_cap, w->libraries[i].lib_blob);
      }
    }
    for (size_t i = 0u; i < w->functions_cap && ok; i++) {
      if (w->functions[i].active) {
        ok = save_lib_blob_push(&lrefs, &lref_cnt, &lref_cap, w->functions[i].lib_blob);
      }
    }
    for (size_t i = 0u; i < w->pipelines_cap && ok; i++) {
      if (w->pipelines[i].active) {
        ok = save_lib_blob_push(&lrefs, &lref_cnt, &lref_cap, w->pipelines[i].lib_blob);
      }
    }
    for (size_t i = 0u; i < w->render_psos_cap && ok; i++) {
      if (w->render_psos[i].active) {
        ok = save_lib_blob_push(&lrefs, &lref_cnt, &lref_cap, w->render_psos[i].vtx_lib_blob);
        if (ok && w->render_psos[i].has_frag) {
          ok = save_lib_blob_push(&lrefs, &lref_cnt, &lref_cap, w->render_psos[i].frag_lib_blob);
        }
      }
    }
    kmst_buf_t s;
    kmst_buf_init(&s);
    for (size_t i = 0u; i < lref_cnt && ok; i++) {
      ok = kmst_w_bytes(&s, lrefs[i]->sha256, KMST_SHA256_LEN) &&
           kmst_w_u32(&s, lrefs[i]->kind) &&
           kmst_w_u64(&s, (uint64_t)lrefs[i]->payload_len) &&
           kmst_w_bytes(&s, lrefs[i]->payload, lrefs[i]->payload_len);
    }
    if (ok) ok = kmst_append_sec(&secs, KMST_SEC_LIB_BLOBS, (uint32_t)lref_cnt, &s, &sec_count);
    kmst_buf_free(&s);
    free((void *)lrefs);
  }

  /* KMST_SEC_FN_SPECS */
  if (ok) {
    save_fn_spec_ref_t *refs = NULL;
    size_t ref_cnt = 0u, ref_cap = 0u;
    for (size_t i = 0u; i < w->functions_cap && ok; i++) {
      const kmtl_core_function_t *fn = &w->functions[i];
      if (!fn->active) continue;
      ok = save_fn_spec_push(&refs, &ref_cnt, &ref_cap, fn->sha256, fn->lib_sha256, fn->name,
                             fn->payload, fn->payload_len);
    }
    for (size_t i = 0u; i < w->pipelines_cap && ok; i++) {
      const kmtl_core_pipeline_t *p = &w->pipelines[i];
      if (!p->active) continue;
      ok = save_fn_spec_push(&refs, &ref_cnt, &ref_cap, p->fn_sha256, p->lib_sha256, p->fn_name,
                             p->fn_payload, p->fn_payload_len);
    }
    for (size_t i = 0u; i < w->render_psos_cap && ok; i++) {
      const kmtl_core_render_pso_t *rp = &w->render_psos[i];
      if (!rp->active) continue;
      ok = save_fn_spec_push(&refs, &ref_cnt, &ref_cap, rp->vtx_sha256, rp->vtx_lib_sha256,
                             rp->vtx_name, rp->vtx_payload, rp->vtx_payload_len);
      if (ok && rp->has_frag) {
        ok = save_fn_spec_push(&refs, &ref_cnt, &ref_cap, rp->frag_sha256, rp->frag_lib_sha256,
                               rp->frag_name, rp->frag_payload, rp->frag_payload_len);
      }
    }
    kmst_buf_t s;
    kmst_buf_init(&s);
    for (size_t i = 0u; i < ref_cnt && ok; i++) {
      ok = kmst_w_bytes(&s, refs[i].sha, KMST_SHA256_LEN) &&
           kmst_w_bytes(&s, refs[i].lib_sha, KMST_SHA256_LEN) &&
           kmst_w_str(&s, refs[i].name) &&
           kmst_w_u64(&s, (uint64_t)refs[i].payload_len) &&
           kmst_w_bytes(&s, refs[i].payload, refs[i].payload_len);
    }
    if (ok) ok = kmst_append_sec(&secs, KMST_SEC_FN_SPECS, (uint32_t)ref_cnt, &s, &sec_count);
    kmst_buf_free(&s);
    free(refs);
  }

  /* KMST_SEC_LIBRARIES */
  if (ok) {
    kmst_buf_t s;
    kmst_buf_init(&s);
    uint32_t cnt = 0u;
    for (size_t i = 0u; i < w->libraries_cap && ok; i++) {
      const kmtl_core_library_t *l = &w->libraries[i];
      if (!l->active || !l->lib_blob) continue;
      ok = kmst_w_u64(&s, l->handle) &&
           kmst_w_u32(&s, l->client_id) &&
           kmst_w_bytes(&s, l->lib_blob->sha256, KMST_SHA256_LEN);
      cnt++;
    }
    if (ok) ok = kmst_append_sec(&secs, KMST_SEC_LIBRARIES, cnt, &s, &sec_count);
    kmst_buf_free(&s);
  }

  /* KMST_SEC_FUNCTIONS */
  if (ok) {
    kmst_buf_t s;
    kmst_buf_init(&s);
    uint32_t cnt = 0u;
    for (size_t i = 0u; i < w->functions_cap && ok; i++) {
      const kmtl_core_function_t *fn = &w->functions[i];
      if (!fn->active) continue;
      ok = kmst_w_u64(&s, fn->handle) &&
           kmst_w_u32(&s, fn->client_id) &&
           kmst_w_bytes(&s, fn->sha256, KMST_SHA256_LEN) &&
           kmst_w_str(&s, fn->name);
      cnt++;
    }
    if (ok) ok = kmst_append_sec(&secs, KMST_SEC_FUNCTIONS, cnt, &s, &sec_count);
    kmst_buf_free(&s);
  }

  /* KMST_SEC_COMPUTE_PSOS */
  if (ok) {
    kmst_buf_t s;
    kmst_buf_init(&s);
    uint32_t cnt = 0u;
    for (size_t i = 0u; i < w->pipelines_cap && ok; i++) {
      const kmtl_core_pipeline_t *p = &w->pipelines[i];
      if (!p->active) continue;
      ok = kmst_w_u64(&s, p->handle) &&
           kmst_w_u32(&s, p->client_id) &&
           kmst_w_bytes(&s, p->fn_sha256, KMST_SHA256_LEN) &&
           kmst_w_u64(&s, (uint64_t)p->max_tg) &&
           kmst_w_u64(&s, p->pso_flags) &&
           kmst_w_str(&s, p->fn_name);
      cnt++;
    }
    if (ok) ok = kmst_append_sec(&secs, KMST_SEC_COMPUTE_PSOS, cnt, &s, &sec_count);
    kmst_buf_free(&s);
  }

  /* KMST_SEC_QUEUES */
  if (ok) {
    kmst_buf_t s;
    kmst_buf_init(&s);
    uint32_t cnt = 0u;
    for (size_t i = 0u; i < w->queues_cap && ok; i++) {
      const kmtl_core_queue_t *q = &w->queues[i];
      if (!q->active) continue;
      ok = kmst_w_u64(&s, q->handle) &&
           kmst_w_u32(&s, q->client_id) &&
           kmst_w_u32(&s, q->comp_slot_idx) &&
           kmst_w_u32(&s, q->comp_gen) &&
           kmst_w_u64(&s, q->submitted_seq) &&
           kmst_w_u64(&s, q->completed_seq) &&
           kmst_w_u64(&s, 0ULL) &&
           kmst_w_u64(&s, q->last_start_ns) &&
           kmst_w_u64(&s, q->last_end_ns) &&
           kmst_w_bytes(&s, q->timings, sizeof(q->timings)) &&
           kmst_w_u32(&s, 0u);
      cnt++;
    }
    if (ok) ok = kmst_append_sec(&secs, KMST_SEC_QUEUES, cnt, &s, &sec_count);
    kmst_buf_free(&s);
  }

  /* KMST_SEC_BUFFERS + KMST_SEC_BUF_SHM_META (102) + KMST_SEC_GPU_VA_META (105) */
  if (ok) {
    kmst_buf_t sb;
    kmst_buf_t sm;
    kmst_buf_t sva;
    kmst_buf_init(&sb);
    kmst_buf_init(&sm);
    kmst_buf_init(&sva);
    ok = kmst_w_u64(&sva, w->va_next);
    uint32_t cnt = 0u;
    for (size_t i = 0u; i < w->buffers_cap && ok; i++) {
      const kmtl_core_buffer_t *b = &w->buffers[i];
      if (!b->active) continue;
      ok = kmst_w_u64(&sb, b->handle) &&
           kmst_w_u32(&sb, b->client_id) &&
           kmst_w_u32(&sb, slot_id) &&
           kmst_w_u32(&sb, b->is_private ? 1u : 0u) &&
           kmst_w_u64(&sb, b->resource_options) &&
           kmst_w_u64(&sb, b->shm_offset) &&
           kmst_w_u64(&sb, b->aligned_len) &&
           kmst_w_u64(&sb, b->requested_len);
      if (!ok) break;
      if (b->is_private) {
        uint8_t *tmp = (uint8_t *)malloc((size_t)b->aligned_len);
        if (!tmp) { ok = false; break; }
        int32_t rc = w->ops->buf_sync(w->backend_ctx, b->backend_buf, KMTL_SYNC_GPU_TO_HOST, 0ULL,
                                      b->aligned_len, tmp);
        if (rc != KMTL_OK) {
          free(tmp);
          ok = false;
          break;
        }
        if (kmst_is_all_zero(tmp, (size_t)b->aligned_len)) {
          ok = kmst_w_u8(&sb, (uint8_t)KMST_DATA_ZERO) && kmst_w_u64(&sb, 0ULL);
        } else {
          ok = kmst_w_u8(&sb, (uint8_t)KMST_DATA_RAW) &&
               kmst_w_u64(&sb, b->aligned_len) &&
               kmst_w_bytes(&sb, tmp, (size_t)b->aligned_len);
        }
        free(tmp);
      } else {
        ok = kmst_w_u8(&sb, (uint8_t)KMST_DATA_NONE) && kmst_w_u64(&sb, 0ULL);
      }
      if (ok) {
        kmst_buf_shm_meta_t mr = {
            .handle = b->handle,
            .client_id = b->client_id,
            .shm_len = b->is_private ? 0ULL : (b->shm_len ? b->shm_len : b->aligned_len),
        };
        ok = kmst_w_buf_shm_meta(&sm, &mr) &&
             kmst_w_u64(&sva, b->handle) &&
             kmst_w_u32(&sva, b->client_id) &&
             kmst_w_u64(&sva, b->guest_va);
      }
      cnt++;
    }
    if (ok) ok = kmst_append_sec(&secs, KMST_SEC_BUFFERS, cnt, &sb, &sec_count);
    if (ok && cnt > 0u) {
      ok = kmst_append_sec(&secs, KMST_SEC_BUF_SHM_META, cnt, &sm, &sec_count);
    }
    if (ok && (cnt > 0u || w->va_next > KMTL_CORE_GUEST_VA_BASE)) {
      ok = kmst_append_sec(&secs, KMST_SEC_GPU_VA_META, cnt, &sva, &sec_count);
    }
    kmst_buf_free(&sb);
    kmst_buf_free(&sm);
    kmst_buf_free(&sva);
  }

  /* KMST_SEC_TEXTURES: detached parents, canonical roots, IOSurface aliases, views.
   * Surface swapchain drawables are excluded here and serialized in KMST_SEC_SURFACES. */
  save_det_parent_t *dets = NULL;
  size_t det_cnt = 0u, det_cap = 0u;
  if (ok) {
    kmst_buf_t s;
    kmst_buf_init(&s);
    uint32_t cnt = 0u;
    uint64_t next_syn = (1ULL << 62);

    for (size_t i = 0u; i < w->textures_cap && ok; i++) {
      const kmtl_core_texture_t *t = &w->textures[i];
      if (!t->active || (!t->is_view && !t->is_iosurf_import) || !t->backing_refcount ||
          t->is_surface_drawable) {
        continue;
      }
      if (kmtl_core_tex_owned_by_surface(w, t->handle)) continue;
      if (find_canonical_root_for_backing(w, t->backing_refcount) != 0ULL) continue;
      bool exists = false;
      for (size_t j = 0u; j < det_cnt; j++) {
        if ((const void *)dets[j].sh == t->backing_refcount) { exists = true; break; }
      }
      if (exists) continue;
      if (det_cnt == det_cap) {
        size_t ncap = 0u;
        save_det_parent_t *nd = (save_det_parent_t *)kmtl_safe_grow_array(
            dets, det_cap, 8u, sizeof(*nd), &ncap, false);
        if (!nd) { ok = false; break; }
        dets = nd;
        det_cap = ncap;
      }
      const kmtl_core_tex_shared_t *sh = (const kmtl_core_tex_shared_t *)t->backing_refcount;
      uint32_t ocid = (sh->root_client_id != 0u && kmtl_core_find_client(w, sh->root_client_id))
                          ? sh->root_client_id
                          : t->client_id;
      dets[det_cnt++] = (save_det_parent_t){
          .sh = sh,
          .syn_id = next_syn++,
          .owner_cid = ocid,
          .sample_view = t,
      };
    }

    for (size_t i = 0u; i < det_cnt && ok; i++) {
      kmtl_core_texture_t tmp = *dets[i].sample_view;
      tmp.desc = dets[i].sh->create_desc;
      tmp.desc.flags &= ~KMTL_TEX_DESC_FLAG_VIEW;
      tmp.desc.parent_handle = 0ULL;
      tmp.desc.base_level = 0u;
      tmp.desc.base_slice = 0u;
      tmp.bpp = kmtl_pixfmt_bytes_per_pixel(tmp.desc.pixel_format);
      tmp.backend_tex = dets[i].sh->backend_tex;
      uint32_t dflags = (uint32_t)KMST_TEX_FLAG_DETACH;
      if (tmp.is_sw_bc) dflags |= (uint32_t)KMST_TEX_FLAG_SW_BC_DECODED;
      if (tmp.is_a8) dflags |= (uint32_t)KMST_TEX_FLAG_A8_SWIZZLE;
      ok = kmst_w_u64(&s, dets[i].syn_id) &&
           kmst_w_u32(&s, dets[i].owner_cid) &&
           kmst_w_u32(&s, dflags) &&
           kmst_w_bytes(&s, &tmp.desc, sizeof(tmp.desc)) &&
           kmtl_core_write_tex_pixels(w, &s, &tmp);
      cnt++;
    }

    for (int pass = 0; pass < 3 && ok; pass++) {
      for (size_t i = 0u; i < w->textures_cap && ok; i++) {
        kmtl_core_texture_t *t = &w->textures[i];
        if (!t->active || t->is_surface_drawable) continue;
        if (kmtl_core_tex_owned_by_surface(w, t->handle)) continue;
        uint64_t canon_h = find_canonical_root_for_backing(w, t->backing_refcount);
        if (canon_h == 0ULL) {
          for (size_t j = 0u; j < det_cnt; j++) {
            if ((const void *)dets[j].sh == t->backing_refcount) {
              canon_h = dets[j].syn_id;
              break;
            }
          }
        }
        bool emit_as_alias = (!t->is_view && canon_h != 0ULL && canon_h != t->handle);
        if (pass == 0 && (t->is_view || emit_as_alias)) continue;
        if (pass == 1 && !emit_as_alias) continue;
        if (pass == 2 && !t->is_view) continue;
        struct kmtl_texture_desc td = t->desc;
        uint32_t rflags = 0u;
        if (t->grant_usage_mask != 0u) td.usage = t->grant_usage_mask;
        if (emit_as_alias) {
          rflags |= (uint32_t)KMST_TEX_FLAG_ALIAS;
          td.parent_handle = canon_h;
        } else if (t->is_view) {
          rflags |= (uint32_t)KMST_TEX_FLAG_VIEW;
          if (t->is_iosurf_import) rflags |= (uint32_t)KMST_TEX_FLAG_ALIAS;
          td.flags |= KMTL_TEX_DESC_FLAG_VIEW;
          td.base_level = t->abs_base_level;
          td.base_slice = t->abs_base_slice;
          td.parent_handle = canon_h;
        }
        if (t->is_sw_bc) rflags |= (uint32_t)KMST_TEX_FLAG_SW_BC_DECODED;
        if (t->is_a8) rflags |= (uint32_t)KMST_TEX_FLAG_A8_SWIZZLE;
        ok = kmst_w_u64(&s, t->handle) &&
             kmst_w_u32(&s, t->client_id) &&
             kmst_w_u32(&s, rflags) &&
             kmst_w_bytes(&s, &td, sizeof(td)) &&
             ((t->is_view || emit_as_alias) ? kmst_w_u32(&s, 0u)
                                            : kmtl_core_write_tex_pixels(w, &s, t));
        cnt++;
      }
    }
    if (ok) ok = kmst_append_sec(&secs, KMST_SEC_TEXTURES, cnt, &s, &sec_count);
    kmst_buf_free(&s);
  }

  /* KMST_SEC_SAMPLERS */
  if (ok) {
    kmst_buf_t s;
    kmst_buf_init(&s);
    uint32_t cnt = 0u;
    for (size_t i = 0u; i < w->samplers_cap && ok; i++) {
      if (!w->samplers[i].active) continue;
      ok = kmst_w_u64(&s, w->samplers[i].handle) &&
           kmst_w_u32(&s, w->samplers[i].client_id) &&
           kmst_w_bytes(&s, &w->samplers[i].desc, sizeof(w->samplers[i].desc));
      cnt++;
    }
    if (ok) ok = kmst_append_sec(&secs, KMST_SEC_SAMPLERS, cnt, &s, &sec_count);
    kmst_buf_free(&s);
  }

  /* KMST_SEC_DEPTH_STENC */
  if (ok) {
    kmst_buf_t s;
    kmst_buf_init(&s);
    uint32_t cnt = 0u;
    for (size_t i = 0u; i < w->depth_stencils_cap && ok; i++) {
      if (!w->depth_stencils[i].active) continue;
      ok = kmst_w_u64(&s, w->depth_stencils[i].handle) &&
           kmst_w_u32(&s, w->depth_stencils[i].client_id) &&
           kmst_w_bytes(&s, &w->depth_stencils[i].desc, sizeof(w->depth_stencils[i].desc));
      cnt++;
    }
    if (ok) ok = kmst_append_sec(&secs, KMST_SEC_DEPTH_STENC, cnt, &s, &sec_count);
    kmst_buf_free(&s);
  }

  /* KMST_SEC_RENDER_PSOS */
  if (ok) {
    kmst_buf_t s;
    kmst_buf_init(&s);
    uint32_t cnt = 0u;
    uint8_t zero_h[KMST_SHA256_LEN] = {0};
    for (size_t i = 0u; i < w->render_psos_cap && ok; i++) {
      const kmtl_core_render_pso_t *rp = &w->render_psos[i];
      if (!rp->active) continue;
      ok = kmst_w_u64(&s, rp->handle) &&
           kmst_w_u32(&s, rp->client_id) &&
           kmst_w_bytes(&s, rp->vtx_sha256, KMST_SHA256_LEN) &&
           kmst_w_u8(&s, rp->has_frag ? 1u : 0u) &&
           kmst_w_bytes(&s, rp->has_frag ? rp->frag_sha256 : zero_h, KMST_SHA256_LEN) &&
           kmst_w_u64(&s, (uint64_t)rp->desc_len) &&
           kmst_w_bytes(&s, rp->desc_payload, rp->desc_len);
      cnt++;
    }
    if (ok) ok = kmst_append_sec(&secs, KMST_SEC_RENDER_PSOS, cnt, &s, &sec_count);
    kmst_buf_free(&s);
  }

  /* KMST_SEC_SURFACES (14) */
  if (ok) {
    kmst_buf_t s;
    kmst_buf_init(&s);
    uint32_t cnt = 0u;
    if (w->surfaces_init) {
      for (uint32_t i = 0u; i < w->surfaces.count && ok; i++) {
        const kmtl_surface_t *sf = &w->surfaces.items[i];
        uint32_t sflags = (sf->framebuffer_only ? 1u : 0u) | (sf->display_sync ? 2u : 0u);
        ok = kmst_w_u64(&s, sf->handle) &&
             kmst_w_u32(&s, sf->client_id) &&
             kmst_w_u32(&s, sf->width) &&
             kmst_w_u32(&s, sf->height) &&
             kmst_w_u32(&s, sf->pixel_format) &&
             kmst_w_u32(&s, sf->drawable_count) &&
             kmst_w_u32(&s, sflags) &&
             kmst_w_u32(&s, sf->generation) &&
             kmst_w_u64(&s, sf->next_drawable_id) &&
             kmst_w_u32(&s, sf->cursor);
        for (uint32_t k = 0u; k < sf->drawable_count && ok; k++) {
          const kmtl_swap_slot_t *sl = &sf->slots[k];
          ok = kmst_w_u64(&s, sl->tex_handle) &&
               kmst_w_u64(&s, sl->drawable_id) &&
               kmst_w_u32(&s, sl->state) &&
               kmst_w_u32(&s, sl->generation);
          if (!ok) break;
          kmtl_core_texture_t *stex = (sl->state == KMTL_SWAP_SLOT_ACQUIRED)
                                          ? kmtl_core_find_texture(w, sl->tex_handle, sf->client_id)
                                          : NULL;
          if (stex && stex->backend_tex) {
            ok = kmtl_core_write_tex_pixels(w, &s, stex);
          } else {
            ok = kmst_w_u32(&s, 0u);
          }
        }
        cnt++;
      }
    }
    if (ok) ok = kmst_append_sec(&secs, KMST_SEC_SURFACES, cnt, &s, &sec_count);
    kmst_buf_free(&s);
  }

  /* KMST_SEC_EVENTS (15) */
  if (ok) {
    kmst_buf_t s;
    kmst_buf_init(&s);
    uint32_t cnt = 0u;
    for (size_t i = 0u; i < w->events_cap && ok; i++) {
      const kmtl_core_event_t *ev = &w->events[i];
      if (!ev->active) continue;
      ok = kmst_w_u64(&s, ev->handle) &&
           kmst_w_u32(&s, ev->client_id) &&
           kmst_w_u64(&s, ev->signaled_value);
      cnt++;
    }
    if (ok) ok = kmst_append_sec(&secs, KMST_SEC_EVENTS, cnt, &s, &sec_count);
    kmst_buf_free(&s);
  }

  /* KMST_SEC_DISPLAY (16) */
  if (ok) {
    kmst_buf_t s;
    kmst_buf_init(&s);
    uint32_t has_disp = w->has_display ? 1u : 0u;
    uint32_t dw = w->display_width ? w->display_width : KMTL_DISP_DEF_W;
    uint32_t dh = w->display_height ? w->display_height : KMTL_DISP_DEF_H;
    ok = kmst_w_u32(&s, has_disp) &&
         kmst_w_u32(&s, dw) &&
         kmst_w_u32(&s, dh) &&
         kmst_w_u32(&s, dw) &&
         kmst_w_u32(&s, dh) &&
         kmst_w_u32(&s, 1000u) &&
         kmst_w_u64(&s, w->display_present_seq) &&
         kmst_append_sec(&secs, KMST_SEC_DISPLAY, 1u, &s, &sec_count);
    kmst_buf_free(&s);
  }

  /* KMST_SEC_IOSURFACES (17) + KMST_SEC_IOSURF_GRANTS (106) */
  if (ok && w->iosurfaces.initialized && w->iosurfaces.count > 0u) {
    kmst_buf_t s, sg;
    kmst_buf_init(&s);
    kmst_buf_init(&sg);
    uint32_t cnt = 0u;
    for (size_t i = 0u; i < w->iosurfaces.count && ok; i++) {
      const kido_vk_iosurf_entry_t *ent = &w->iosurfaces.entries[i];
      if (!ent->backing || ent->holder_count == 0u) continue;
      uint64_t canon_h = find_canonical_root_for_backing(w, ent->backing);
      if (canon_h == 0ULL) {
        for (size_t j = 0u; j < det_cnt; j++) {
          if ((const void *)dets[j].sh == ent->backing) {
            canon_h = dets[j].syn_id;
            break;
          }
        }
      }
      uint32_t live_hcnt = 0u;
      for (size_t j = 0u; j < ent->holder_count; j++) {
        kmtl_core_texture_t *ht =
            kmtl_core_find_texture(w, ent->holders[j].handle, ent->holders[j].client_id);
        if (ht && ht->backing_refcount == ent->backing) live_hcnt++;
      }
      if (canon_h == 0ULL || live_hcnt == 0u) continue;
      if (live_hcnt > 256u) { ok = false; break; }
      ok = kmst_w_bytes(&s, ent->token, KMTL_IOSURFACE_TOKEN_LEN) &&
           kmst_w_u64(&s, canon_h) &&
           kmst_w_u32(&s, ent->meta.bytes_per_row) &&
           kmst_w_u32(&s, ent->meta.flags) &&
           kmst_w_u32(&s, live_hcnt);
      for (size_t j = 0u; j < ent->holder_count && ok; j++) {
        kmtl_core_texture_t *ht =
            kmtl_core_find_texture(w, ent->holders[j].handle, ent->holders[j].client_id);
        if (!ht || ht->backing_refcount != ent->backing) continue;
        ok = kmst_w_u64(&s, ent->holders[j].handle) &&
             kmst_w_u32(&s, ent->holders[j].client_id);
      }
      if (ok) {
        ok = kmst_w_bytes(&sg, ent->token, KMTL_IOSURFACE_TOKEN_LEN) &&
             kmst_w_u32(&sg, ent->meta.usage) &&
             kmst_w_u32(&sg, ent->meta.pixel_format) &&
             kmst_w_u32(&sg, ent->meta.texture_type) &&
             kmst_w_u32(&sg, ent->meta.width) &&
             kmst_w_u32(&sg, ent->meta.height) &&
             kmst_w_u32(&sg, ent->meta.depth) &&
             kmst_w_u32(&sg, ent->meta.mip_levels) &&
             kmst_w_u32(&sg, ent->meta.array_length) &&
             kmst_w_u32(&sg, ent->meta.base_level) &&
             kmst_w_u32(&sg, ent->meta.level_count) &&
             kmst_w_u32(&sg, ent->meta.base_slice) &&
             kmst_w_u32(&sg, ent->meta.slice_count);
      }
      cnt++;
    }
    if (ok && cnt > 0u) {
      ok = kmst_append_sec(&secs, KMST_SEC_IOSURFACES, cnt, &s, &sec_count) &&
           kmst_append_sec(&secs, KMST_SEC_IOSURF_GRANTS, cnt, &sg, &sec_count);
    }
    kmst_buf_free(&s);
    kmst_buf_free(&sg);
  }
  free(dets);

  /* KMST_SEC_SLOT_NEXT_HANDLE (103) */
  if (ok) {
    kmst_buf_t s;
    kmst_buf_init(&s);
    kmst_slot_next_handle_t nh = {.slot_id = slot_id, .next_handle = w->handles.next_handle};
    ok = kmst_w_slot_next_handle(&s, &nh) &&
         kmst_append_sec(&secs, KMST_SEC_SLOT_NEXT_HANDLE, 1u, &s, &sec_count);
    kmst_buf_free(&s);
  }

  if (!ok) {
    kmst_buf_free(&secs);
    return KMTL_ERR_IO;
  }
  if (max_blob_bytes > 0ULL &&
      ((uint64_t)sizeof(kmst_header_t) > max_blob_bytes ||
       (uint64_t)secs.len > max_blob_bytes - (uint64_t)sizeof(kmst_header_t))) {
    kmst_buf_free(&secs);
    return KMTL_ERR_NOMEM;
  }

  kmst_header_t hdr = {
      .magic = KMST_MAGIC,
      .version = KMST_VERSION,
      .flags = w->has_display ? KMST_HDR_HAS_DISPLAY : 0u,
      .host_page_size = w->host_page_size,
      .shm_limit_bytes = w->shm_size,
      .next_handle = w->handles.next_handle,
      .next_session_tok = 0ULL,
      .topology_epoch = 0ULL,
      .hotplug_next_gen = slot_gen + 1u,
      .hotplug_max_slots = 1u,
      .section_count = sec_count,
      .reserved = 0u,
  };
  ok = kmst_w_bytes(out_blob, &hdr, sizeof(hdr)) &&
       kmst_w_bytes(out_blob, secs.data, secs.len);
  kmst_buf_free(&secs);
  if (!ok) return KMTL_ERR_NOMEM;
  w->core_stats.kmst_saves++;
  return KMTL_OK;
}
