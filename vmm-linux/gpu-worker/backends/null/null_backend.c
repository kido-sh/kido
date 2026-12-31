/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "null_backend.h"
#include "kmtl_core_gpu_profile.h"
#include "kmtl_core_state.h"
#include "kmtl_core_wire.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  bool active;
  uint64_t handle;
  uint32_t client_id;
  uint64_t aligned_len;
  bool is_private;
  uint8_t *data; /* owned if is_private, else points into shm_base */
} null_buf_t;

typedef struct {
  uint32_t ref_count;
  uint64_t total_bytes;
  uint8_t *pixels;
} null_tex_backing_t;

typedef struct {
  bool active;
  uint64_t handle;
  uint32_t client_id;
  struct kmtl_texture_desc desc;
  uint32_t bpp;
  kmtl_tex_aspect_info_t aspects;
  uint64_t total_bytes;
  null_tex_backing_t *backing;
  uint8_t *pixels; /* alias to backing->pixels */
} null_tex_t;

typedef struct {
  bool active;
  uint64_t handle;
  uint32_t client_id;
  bool is_render;
  uint32_t max_tg;
  char entry_name[128];
} null_pso_t;

typedef struct {
  uint8_t *shm_base;
  uint64_t shm_size;
  uint32_t host_page_size;
  uint64_t max_vram_bytes;
  uint64_t vram_bytes_live;

  null_buf_t **bufs;
  size_t bufs_cap;
  null_tex_t **texs;
  size_t texs_cap;
  null_pso_t **psos;
  size_t psos_cap;

  kmtl_gpu_completion_t *comps;
  size_t comps_count;
  size_t comps_cap;

  kmtl_gpu_stats_t stats;
} null_ctx_t;

static null_buf_t *find_null_buf(null_ctx_t *ctx, uint32_t cid, uint64_t handle) {
  for (size_t i = 0u; i < ctx->bufs_cap; i++) {
    null_buf_t *b = ctx->bufs[i];
    if (b && b->active && b->handle == handle && (cid == 0u || b->client_id == cid)) return b;
  }
  return NULL;
}

static null_tex_t *find_null_tex(null_ctx_t *ctx, uint32_t cid, uint64_t handle) {
  for (size_t i = 0u; i < ctx->texs_cap; i++) {
    null_tex_t *t = ctx->texs[i];
    if (t && t->active && t->handle == handle && (cid == 0u || t->client_id == cid)) return t;
  }
  return NULL;
}

static bool compute_mip_layout(const null_tex_t *t,
                               uint32_t aspect_code,
                               uint32_t slice,
                               uint32_t level,
                               uint32_t *out_w,
                               uint32_t *out_h,
                               uint32_t *out_d,
                               uint32_t *out_aspect_bpp,
                               uint64_t *out_off) {
  uint32_t mips = t->desc.mipmap_level_count ? t->desc.mipmap_level_count : 1u;
  uint32_t slices = kmtl_texture_slice_count(&t->desc);
  if (slices == 0u || level >= mips || slice >= slices) return false;

  uint32_t aidx = UINT32_MAX;
  for (uint32_t i = 0u; i < t->aspects.aspect_count; i++) {
    if (t->aspects.aspect_codes[i] == aspect_code) {
      aidx = i;
      break;
    }
  }
  if (aidx == UINT32_MAX) return false;

  uint32_t base_h = (t->desc.texture_type == 0u || t->desc.texture_type == 1u) ? 1u : t->desc.height;
  uint32_t base_d = (t->desc.texture_type == 7u) ? (t->desc.depth ? t->desc.depth : 1u) : 1u;

  uint64_t plane_off = 0ULL;
  for (uint32_t p = 0u; p < aidx; p++) {
    uint32_t pw = t->desc.width, ph = base_h, pd = base_d;
    uint32_t pbpp = t->aspects.aspect_bpp[p];
    for (uint32_t m = 0u; m < mips; m++) {
      plane_off += (uint64_t)pw * (uint64_t)ph * (uint64_t)pd * (uint64_t)pbpp * (uint64_t)slices;
      if (pw > 1u) pw >>= 1;
      if (ph > 1u) ph >>= 1;
      if (pd > 1u) pd >>= 1;
    }
  }

  uint32_t abpp = t->aspects.aspect_bpp[aidx];
  uint64_t off = plane_off;
  uint32_t mw = t->desc.width;
  uint32_t mh = base_h;
  uint32_t md = base_d;
  for (uint32_t m = 0u; m < level; m++) {
    uint64_t level_bytes = (uint64_t)mw * (uint64_t)mh * (uint64_t)md * (uint64_t)abpp;
    off += level_bytes * (uint64_t)slices;
    if (mw > 1u) mw >>= 1;
    if (mh > 1u) mh >>= 1;
    if (md > 1u) md >>= 1;
  }
  uint64_t slice_bytes = (uint64_t)mw * (uint64_t)mh * (uint64_t)md * (uint64_t)abpp;
  off += slice_bytes * (uint64_t)slice;
  if (off > t->total_bytes || slice_bytes > t->total_bytes - off) return false;
  *out_w = mw;
  *out_h = mh;
  *out_d = md;
  *out_aspect_bpp = abpp;
  *out_off = off;
  return true;
}

static int32_t null_probe(const char *subspec, kmtl_gpu_probe_info_t *out_info) {
  (void)subspec;
  if (!out_info) return KMTL_ERR_INVAL;
  memset(out_info, 0, sizeof(*out_info));
  snprintf(out_info->device_name, sizeof(out_info->device_name), "Kido Null Conformance GPU");
  out_info->registry_id = 0x4B49444F4E554C4CULL;
  out_info->max_buffer_length = 256ULL << 20;
  out_info->recommended_max_working_set_size = 512ULL << 20;
  out_info->gpu_family_mask = KMTL_FAM_COMMON1 | KMTL_FAM_COMMON2 | KMTL_FAM_COMMON3 |
                              KMTL_FAM_APPLE7 | KMTL_FAM_METAL3;
  out_info->max_threads_per_threadgroup[0] = 1024u;
  out_info->max_threads_per_threadgroup[1] = 1024u;
  out_info->max_threads_per_threadgroup[2] = 64u;
  out_info->max_threadgroup_memory_length = 32768u;
  out_info->host_page_size = 16384u;
  out_info->feature_flags = KMTL_FEAT_UNIFIED_MEMORY | KMTL_FEAT_GRAPHICS |
                            KMTL_FEAT_COMPLETION_PAGE | KMTL_FEAT_DMA_COHERENT |
                            KMTL_FEAT_IOSURFACE;
  out_info->dmabuf_tail_guard_bytes = 0u;
  out_info->artifact_format_mask =
      KMTL_ARTIFACT_NULL | KMTL_ARTIFACT_SPIRV | KMTL_ARTIFACT_AIRN | KMTL_ARTIFACT_MSL;
  out_info->vendor_kind = (uint32_t)KMTL_GPU_VENDOR_SOFTWARE;
  return KMTL_OK;
}

static int32_t null_open(const kmtl_gpu_open_cfg_t *cfg, void **out_ctx) {
  if (!cfg || !out_ctx || !cfg->shm_base || cfg->shm_size == 0ULL) return KMTL_ERR_INVAL;
  null_ctx_t *ctx = (null_ctx_t *)calloc(1u, sizeof(*ctx));
  if (!ctx) return KMTL_ERR_NOMEM;
  ctx->shm_base = cfg->shm_base;
  ctx->shm_size = cfg->shm_size;
  ctx->host_page_size = cfg->host_page_size ? cfg->host_page_size : 16384u;
  ctx->max_vram_bytes = cfg->max_vram_bytes ? cfg->max_vram_bytes : (512ULL << 20);
  *out_ctx = ctx;
  return KMTL_OK;
}

static void null_close(void *vctx) {
  null_ctx_t *ctx = (null_ctx_t *)vctx;
  if (!ctx) return;
  for (size_t i = 0u; i < ctx->bufs_cap; i++) {
    if (ctx->bufs[i]) {
      if (ctx->bufs[i]->is_private) free(ctx->bufs[i]->data);
      free(ctx->bufs[i]);
    }
  }
  for (size_t i = 0u; i < ctx->texs_cap; i++) {
    if (ctx->texs[i]) {
      null_tex_t *t = ctx->texs[i];
      ctx->texs[i] = NULL;
      if (t->backing) {
        if (t->backing->ref_count > 1u) {
          t->backing->ref_count--;
        } else {
          free(t->backing->pixels);
          free(t->backing);
        }
      }
      free(t);
    }
  }
  for (size_t i = 0u; i < ctx->psos_cap; i++) {
    free(ctx->psos[i]);
  }
  free(ctx->bufs);
  free(ctx->texs);
  free(ctx->psos);
  free(ctx->comps);
  free(ctx);
}

static uint32_t null_artifact_formats(void *vctx) {
  (void)vctx;
  return KMTL_ARTIFACT_NULL | KMTL_ARTIFACT_SPIRV | KMTL_ARTIFACT_AIRN | KMTL_ARTIFACT_MSL;
}

static int32_t null_buf_create(void *vctx, const kmtl_gpu_buf_desc_t *desc, void **out_buf) {
  null_ctx_t *ctx = (null_ctx_t *)vctx;
  if (!ctx || !desc || !out_buf || desc->aligned_len == 0ULL) return KMTL_ERR_INVAL;

  uint8_t *data = NULL;
  if (desc->is_private) {
    if (desc->aligned_len > ctx->max_vram_bytes ||
        ctx->vram_bytes_live > ctx->max_vram_bytes - desc->aligned_len) {
      return KMTL_ERR_NOMEM;
    }
    data = (uint8_t *)calloc(1u, (size_t)desc->aligned_len);
    if (!data) return KMTL_ERR_NOMEM;
  } else {
    if (desc->shm_offset == KMTL_SHM_OFFSET_NONE || desc->shm_offset > ctx->shm_size ||
        desc->aligned_len > ctx->shm_size - desc->shm_offset) {
      return KMTL_ERR_INVAL;
    }
    data = ctx->shm_base + desc->shm_offset;
  }

  null_buf_t *b = (null_buf_t *)calloc(1u, sizeof(*b));
  if (!b) {
    if (desc->is_private) free(data);
    return KMTL_ERR_NOMEM;
  }
  b->active = true;
  b->handle = desc->handle;
  b->client_id = desc->client_id;
  b->aligned_len = desc->aligned_len;
  b->is_private = desc->is_private;
  b->data = data;

  size_t idx = SIZE_MAX;
  for (size_t i = 0u; i < ctx->bufs_cap; i++) {
    if (!ctx->bufs[i]) { idx = i; break; }
  }
  if (idx == SIZE_MAX) {
    size_t ncap = 0u;
    null_buf_t **nb = (null_buf_t **)kmtl_safe_grow_array(
        ctx->bufs, ctx->bufs_cap, 32u, sizeof(*nb), &ncap, true);
    if (!nb) {
      if (b->is_private) free(b->data);
      free(b);
      return KMTL_ERR_NOMEM;
    }
    idx = ctx->bufs_cap;
    ctx->bufs = nb;
    ctx->bufs_cap = ncap;
  }
  ctx->bufs[idx] = b;
  if (b->is_private) {
    ctx->vram_bytes_live += b->aligned_len;
    ctx->stats.vram_bytes_live = ctx->vram_bytes_live;
  }
  ctx->stats.buffers_created++;
  *out_buf = b;
  return KMTL_OK;
}

static void null_buf_destroy(void *vctx, void *vbuf) {
  null_ctx_t *ctx = (null_ctx_t *)vctx;
  null_buf_t *b = (null_buf_t *)vbuf;
  if (!ctx || !b) return;
  for (size_t i = 0u; i < ctx->bufs_cap; i++) {
    if (ctx->bufs[i] == b) {
      ctx->bufs[i] = NULL;
      break;
    }
  }
  if (b->is_private) {
    if (ctx->vram_bytes_live >= b->aligned_len) ctx->vram_bytes_live -= b->aligned_len;
    ctx->stats.vram_bytes_live = ctx->vram_bytes_live;
    free(b->data);
  }
  ctx->stats.buffers_destroyed++;
  free(b);
}

static int32_t null_buf_sync(void *vctx,
                             void *vbuf,
                             kmtl_gpu_sync_dir_t dir,
                             uint64_t offset,
                             uint64_t len,
                             void *host_ptr) {
  null_ctx_t *ctx = (null_ctx_t *)vctx;
  null_buf_t *b = (null_buf_t *)vbuf;
  if (!ctx || !b || !b->active || !b->data) return KMTL_ERR_INVALID_HANDLE;
  if (offset > b->aligned_len || len > b->aligned_len - offset) return KMTL_ERR_INVAL;
  if (len == 0ULL) return KMTL_OK;
  if (!host_ptr) return KMTL_ERR_INVAL;

  if (dir == KMTL_SYNC_HOST_TO_GPU) {
    memmove(b->data + offset, host_ptr, (size_t)len);
  } else if (dir == KMTL_SYNC_GPU_TO_HOST) {
    memmove(host_ptr, b->data + offset, (size_t)len);
  } else {
    return KMTL_ERR_INVAL;
  }
  ctx->stats.staging_copy_bytes += len;
  return KMTL_OK;
}

static int32_t null_tex_create(void *vctx, const kmtl_gpu_tex_desc_t *desc, void **out_tex) {
  null_ctx_t *ctx = (null_ctx_t *)vctx;
  if (!ctx || !desc || !out_tex) return KMTL_ERR_INVAL;

  null_tex_backing_t *bk = NULL;
  uint32_t bpp = 0u;
  uint64_t total_bytes = 0ULL;
  struct kmtl_texture_desc eff_desc = desc->desc;

  if (desc->is_alias) {
    null_tex_t *par = find_null_tex(ctx, 0u, desc->parent_handle);
    if (!par || !par->backing || par->backing->ref_count == UINT32_MAX) {
      return KMTL_ERR_INVALID_HANDLE;
    }
    bk = par->backing;
    bk->ref_count++;
    bpp = par->bpp;
    total_bytes = bk->total_bytes;
    eff_desc = par->desc;
  } else {
    if (!kmtl_texture_compute_total_bytes(&desc->desc, &bpp, &total_bytes)) {
      return KMTL_ERR_INVAL;
    }
    if (total_bytes > ctx->max_vram_bytes ||
        ctx->vram_bytes_live > ctx->max_vram_bytes - total_bytes) {
      return KMTL_ERR_NOMEM;
    }
    uint8_t *px = (uint8_t *)calloc(1u, (size_t)total_bytes);
    if (!px) return KMTL_ERR_NOMEM;
    bk = (null_tex_backing_t *)calloc(1u, sizeof(*bk));
    if (!bk) {
      free(px);
      return KMTL_ERR_NOMEM;
    }
    bk->ref_count = 1u;
    bk->total_bytes = total_bytes;
    bk->pixels = px;
  }

  null_tex_t *t = (null_tex_t *)calloc(1u, sizeof(*t));
  if (!t) {
    if (bk->ref_count > 1u) {
      bk->ref_count--;
    } else {
      free(bk->pixels);
      free(bk);
    }
    return KMTL_ERR_NOMEM;
  }
  t->active = true;
  t->handle = desc->handle;
  t->client_id = desc->client_id;
  t->desc = eff_desc;
  t->bpp = bpp;
  if (!kmtl_pixfmt_aspect_info(t->desc.pixel_format, &t->aspects)) {
    if (bk->ref_count > 1u) {
      bk->ref_count--;
    } else {
      free(bk->pixels);
      free(bk);
    }
    free(t);
    return KMTL_ERR_INVAL;
  }
  t->total_bytes = total_bytes;
  t->backing = bk;
  t->pixels = bk->pixels;

  size_t idx = SIZE_MAX;
  for (size_t i = 0u; i < ctx->texs_cap; i++) {
    if (!ctx->texs[i]) { idx = i; break; }
  }
  if (idx == SIZE_MAX) {
    size_t ncap = 0u;
    null_tex_t **nt = (null_tex_t **)kmtl_safe_grow_array(
        ctx->texs, ctx->texs_cap, 32u, sizeof(*nt), &ncap, true);
    if (!nt) {
      if (bk->ref_count > 1u) {
        bk->ref_count--;
      } else {
        free(bk->pixels);
        free(bk);
      }
      free(t);
      return KMTL_ERR_NOMEM;
    }
    idx = ctx->texs_cap;
    ctx->texs = nt;
    ctx->texs_cap = ncap;
  }
  ctx->texs[idx] = t;
  if (!desc->is_alias) {
    ctx->vram_bytes_live += total_bytes;
    ctx->stats.vram_bytes_live = ctx->vram_bytes_live;
  }
  ctx->stats.textures_created++;
  *out_tex = t;
  return KMTL_OK;
}

static void null_tex_destroy(void *vctx, void *vtex) {
  null_ctx_t *ctx = (null_ctx_t *)vctx;
  null_tex_t *t = (null_tex_t *)vtex;
  if (!ctx || !t) return;
  for (size_t i = 0u; i < ctx->texs_cap; i++) {
    if (ctx->texs[i] == t) {
      ctx->texs[i] = NULL;
      break;
    }
  }
  if (t->backing) {
    if (t->backing->ref_count > 1u) {
      t->backing->ref_count--;
    } else {
      if (ctx->vram_bytes_live >= t->backing->total_bytes) {
        ctx->vram_bytes_live -= t->backing->total_bytes;
      }
      ctx->stats.vram_bytes_live = ctx->vram_bytes_live;
      free(t->backing->pixels);
      free(t->backing);
    }
  }
  ctx->stats.textures_destroyed++;
  free(t);
}

static int32_t null_tex_xfer(void *vctx, void *vtex, const kmtl_gpu_tex_xfer_t *xfer) {
  null_ctx_t *ctx = (null_ctx_t *)vctx;
  null_tex_t *t = (null_tex_t *)vtex;
  if (!ctx || !t || !t->active || !t->pixels || !xfer) return KMTL_ERR_INVALID_HANDLE;
  if (xfer->width == 0u || xfer->height == 0u || xfer->depth == 0u || !xfer->host_ptr) {
    return KMTL_ERR_INVAL;
  }

  uint32_t aspect_code = xfer->aspect;
  if (aspect_code == 0u && t->aspects.aspect_count > 0u && t->aspects.aspect_codes[0] != 0u) {
    aspect_code = t->aspects.aspect_codes[0];
  }
  uint32_t mw = 0u, mh = 0u, md = 0u, abpp = 0u;
  uint64_t base_off = 0ULL;
  if (!compute_mip_layout(t, aspect_code, xfer->slice, xfer->level, &mw, &mh, &md, &abpp,
                          &base_off)) {
    return KMTL_ERR_INVAL;
  }

  uint64_t bpr = 0ULL, bpi = 0ULL, need_host = 0ULL;
  if (!kmtl_texture_validate_xfer_layout(&t->desc, abpp, xfer->slice, xfer->level,
                                         xfer->origin_x, xfer->origin_y, xfer->origin_z,
                                         xfer->width, xfer->height, xfer->depth,
                                         xfer->bytes_per_row, xfer->bytes_per_image,
                                         (uint64_t)xfer->host_len, &bpr, &bpi, &need_host)) {
    return KMTL_ERR_INVAL;
  }
  uint64_t row_bytes = (uint64_t)xfer->width * (uint64_t)abpp;
  uint64_t tex_row_stride = (uint64_t)mw * (uint64_t)abpp;
  uint64_t tex_plane_stride = tex_row_stride * (uint64_t)mh;
  uint8_t *host = (uint8_t *)xfer->host_ptr;

  for (uint32_t z = 0u; z < xfer->depth; z++) {
    for (uint32_t y = 0u; y < xfer->height; y++) {
      uint64_t toff = base_off + (uint64_t)(xfer->origin_z + z) * tex_plane_stride +
                      (uint64_t)(xfer->origin_y + y) * tex_row_stride +
                      (uint64_t)xfer->origin_x * (uint64_t)abpp;
      uint64_t hoff = (uint64_t)z * bpi + (uint64_t)y * bpr;
      if (xfer->dir == KMTL_SYNC_HOST_TO_GPU) {
        memcpy(t->pixels + toff, host + hoff, (size_t)row_bytes);
      } else if (xfer->dir == KMTL_SYNC_GPU_TO_HOST) {
        memcpy(host + hoff, t->pixels + toff, (size_t)row_bytes);
      } else {
        return KMTL_ERR_INVAL;
      }
    }
  }
  ctx->stats.staging_copy_bytes += row_bytes * (uint64_t)xfer->height * (uint64_t)xfer->depth;
  return KMTL_OK;
}

static int32_t null_pso_create(void *vctx, const kmtl_gpu_pso_desc_t *desc, void **out_pso) {
  null_ctx_t *ctx = (null_ctx_t *)vctx;
  if (!ctx || !desc || !out_pso || !desc->entry_name || desc->entry_name[0] == '\0') {
    return KMTL_ERR_INVAL;
  }
  null_pso_t *p = (null_pso_t *)calloc(1u, sizeof(*p));
  if (!p) return KMTL_ERR_NOMEM;
  p->active = true;
  p->handle = desc->handle;
  p->client_id = desc->client_id;
  p->is_render = desc->is_render;
  p->max_tg = desc->max_tg ? desc->max_tg : 1024u;
  snprintf(p->entry_name, sizeof(p->entry_name), "%s", desc->entry_name);

  size_t idx = SIZE_MAX;
  for (size_t i = 0u; i < ctx->psos_cap; i++) {
    if (!ctx->psos[i]) { idx = i; break; }
  }
  if (idx == SIZE_MAX) {
    size_t ncap = 0u;
    null_pso_t **np = (null_pso_t **)kmtl_safe_grow_array(
        ctx->psos, ctx->psos_cap, 16u, sizeof(*np), &ncap, true);
    if (!np) {
      free(p);
      return KMTL_ERR_NOMEM;
    }
    idx = ctx->psos_cap;
    ctx->psos = np;
    ctx->psos_cap = ncap;
  }
  ctx->psos[idx] = p;
  ctx->stats.psos_created++;
  *out_pso = p;
  return KMTL_OK;
}

static void null_pso_destroy(void *vctx, void *vpso) {
  null_ctx_t *ctx = (null_ctx_t *)vctx;
  null_pso_t *p = (null_pso_t *)vpso;
  if (!ctx || !p) return;
  for (size_t i = 0u; i < ctx->psos_cap; i++) {
    if (ctx->psos[i] == p) {
      ctx->psos[i] = NULL;
      break;
    }
  }
  ctx->stats.psos_destroyed++;
  free(p);
}

static int32_t null_submit_cb(void *vctx, const kmtl_gpu_submit_batch_t *batch) {
  null_ctx_t *ctx = (null_ctx_t *)vctx;
  if (!ctx || !batch) return KMTL_ERR_INVAL;

  uint64_t start_ns = kmtl_monotonic_ns();
  int32_t exec_rc = KMTL_OK;

  size_t pos = 0u;
  while (pos < batch->cmd_len && exec_rc == KMTL_OK) {
    if (batch->cmd_len - pos < sizeof(struct kmtl_cmd_hdr)) {
      exec_rc = KMTL_ERR_INVAL;
      break;
    }
    struct kmtl_cmd_hdr hdr;
    memcpy(&hdr, batch->cmd_bytes + pos, sizeof(hdr));
    if (hdr.size < sizeof(hdr) || hdr.size > batch->cmd_len - pos) {
      exec_rc = KMTL_ERR_INVAL;
      break;
    }
    const uint8_t *rec = batch->cmd_bytes + pos;

    switch (hdr.op) {
    case KMTL_CMD_BLIT_FILL_BUFFER: {
      struct kmtl_cmd_blit_fill c;
      memcpy(&c, rec, sizeof(c));
      null_buf_t *dst = find_null_buf(ctx, batch->client_id, c.dst_handle);
      if (!dst || c.offset > dst->aligned_len || c.size > dst->aligned_len - c.offset) {
        exec_rc = KMTL_ERR_INVAL;
        break;
      }
      if (c.size > 0ULL) memset(dst->data + c.offset, c.value, (size_t)c.size);
      ctx->stats.blit_ops++;
      break;
    }

    case KMTL_CMD_BLIT_COPY_BUFFER: {
      struct kmtl_cmd_blit_copy c;
      memcpy(&c, rec, sizeof(c));
      null_buf_t *src = find_null_buf(ctx, batch->client_id, c.src_handle);
      null_buf_t *dst = find_null_buf(ctx, batch->client_id, c.dst_handle);
      if (!src || !dst ||
          c.src_offset > src->aligned_len || c.size > src->aligned_len - c.src_offset ||
          c.dst_offset > dst->aligned_len || c.size > dst->aligned_len - c.dst_offset) {
        exec_rc = KMTL_ERR_INVAL;
        break;
      }
      if (c.size > 0ULL) {
        memmove(dst->data + c.dst_offset, src->data + c.src_offset, (size_t)c.size);
      }
      ctx->stats.blit_ops++;
      break;
    }

    case KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE:
    case KMTL_CMD_BLIT_COPY_TEXTURE_TO_BUFFER: {
      struct kmtl_cmd_blit_buf_tex c;
      memcpy(&c, rec, sizeof(c));
      null_buf_t *b = find_null_buf(ctx, batch->client_id, c.buf_handle);
      null_tex_t *t = find_null_tex(ctx, batch->client_id, c.tex_handle);
      if (!b || !t || c.buf_offset > b->aligned_len) {
        exec_rc = KMTL_ERR_INVAL;
        break;
      }
      uint32_t abpp = 0u;
      uint32_t aspect = kmtl_texture_resolve_xfer_aspect(t->desc.pixel_format, c.options, &abpp);
      if (abpp == 0u) {
        exec_rc = KMTL_ERR_INVAL;
        break;
      }
      kmtl_gpu_tex_xfer_t xfer = {
          .dir = (hdr.op == KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE) ? KMTL_SYNC_HOST_TO_GPU
                                                                  : KMTL_SYNC_GPU_TO_HOST,
          .aspect = aspect,
          .slice = c.slice,
          .level = c.level,
          .origin_x = c.ox,
          .origin_y = c.oy,
          .origin_z = c.oz,
          .width = c.w,
          .height = c.h,
          .depth = c.d,
          .bytes_per_row = c.bytes_per_row,
          .bytes_per_image = c.bytes_per_image,
          .host_ptr = b->data + c.buf_offset,
          .host_len = (size_t)(b->aligned_len - c.buf_offset),
      };
      exec_rc = null_tex_xfer(ctx, t, &xfer);
      if (exec_rc == KMTL_OK) ctx->stats.blit_ops++;
      break;
    }

    case KMTL_CMD_BLIT_COPY_TEXTURE_TO_TEXTURE: {
      struct kmtl_cmd_blit_tex_tex c;
      memcpy(&c, rec, sizeof(c));
      null_tex_t *st = find_null_tex(ctx, batch->client_id, c.src_handle);
      null_tex_t *dt = find_null_tex(ctx, batch->client_id, c.dst_handle);
      if (!st || !dt || st->aspects.aspect_count == 0u ||
          st->aspects.aspect_count != dt->aspects.aspect_count) {
        exec_rc = KMTL_ERR_INVAL;
        break;
      }
      for (uint32_t a = 0u; a < st->aspects.aspect_count && exec_rc == KMTL_OK; a++) {
        if (st->aspects.aspect_codes[a] != dt->aspects.aspect_codes[a] ||
            st->aspects.aspect_bpp[a] != dt->aspects.aspect_bpp[a]) {
          exec_rc = KMTL_ERR_INVAL;
          break;
        }
        uint32_t abpp = st->aspects.aspect_bpp[a];
        uint32_t aspect = st->aspects.aspect_codes[a];
        uint64_t bpr = 0ULL, bpi = 0ULL, total = 0ULL;
        if (!kmtl_texture_validate_xfer_layout(&st->desc, abpp, c.src_slice, c.src_level,
                                               c.src_x, c.src_y, c.src_z, c.w, c.h, c.d,
                                               0ULL, 0ULL, st->total_bytes, &bpr, &bpi, &total) ||
            !kmtl_texture_validate_xfer_layout(&dt->desc, abpp, c.dst_slice, c.dst_level,
                                               c.dst_x, c.dst_y, c.dst_z, c.w, c.h, c.d,
                                               bpr, bpi, dt->total_bytes, NULL, NULL, NULL)) {
          exec_rc = KMTL_ERR_INVAL;
          break;
        }
        uint8_t *tmp = (uint8_t *)malloc((size_t)total);
        if (!tmp) { exec_rc = KMTL_ERR_NOMEM; break; }
        kmtl_gpu_tex_xfer_t rx = {
            .dir = KMTL_SYNC_GPU_TO_HOST,
            .aspect = aspect,
            .slice = c.src_slice, .level = c.src_level,
            .origin_x = c.src_x, .origin_y = c.src_y, .origin_z = c.src_z,
            .width = c.w, .height = c.h, .depth = c.d,
            .bytes_per_row = bpr, .bytes_per_image = bpi,
            .host_ptr = tmp, .host_len = (size_t)total,
        };
        kmtl_gpu_tex_xfer_t wx = {
            .dir = KMTL_SYNC_HOST_TO_GPU,
            .aspect = aspect,
            .slice = c.dst_slice, .level = c.dst_level,
            .origin_x = c.dst_x, .origin_y = c.dst_y, .origin_z = c.dst_z,
            .width = c.w, .height = c.h, .depth = c.d,
            .bytes_per_row = bpr, .bytes_per_image = bpi,
            .host_ptr = tmp, .host_len = (size_t)total,
        };
        exec_rc = null_tex_xfer(ctx, st, &rx);
        if (exec_rc == KMTL_OK) exec_rc = null_tex_xfer(ctx, dt, &wx);
        free(tmp);
      }
      if (exec_rc == KMTL_OK) ctx->stats.blit_ops++;
      break;
    }

    case KMTL_CMD_DISPATCH_THREADGROUPS:
    case KMTL_CMD_DISPATCH_THREADS:
    case KMTL_CMD_DISPATCH_INDIRECT:
      ctx->stats.compute_dispatches++;
      break;

    case KMTL_CMD_MEMORY_BARRIER:
      ctx->stats.compute_barriers++;
      break;

    case KMTL_CMD_DRAW_PRIMITIVES:
    case KMTL_CMD_DRAW_INDEXED_PRIMITIVES:
    case KMTL_CMD_DRAW_PRIMITIVES_INDIRECT:
    case KMTL_CMD_DRAW_INDEXED_PRIMITIVES_INDIRECT:
      ctx->stats.render_draws++;
      break;

    default:
      break;
    }

    pos += hdr.size;
  }

  uint64_t end_ns = kmtl_monotonic_ns();
  if (exec_rc != KMTL_OK) return exec_rc;
  ctx->stats.queue_submits++;

  if (ctx->comps_count == ctx->comps_cap) {
    size_t ncap = 0u;
    kmtl_gpu_completion_t *nc = (kmtl_gpu_completion_t *)kmtl_safe_grow_array(
        ctx->comps, ctx->comps_cap, 32u, sizeof(*nc), &ncap, false);
    if (!nc) return KMTL_ERR_NOMEM;
    ctx->comps = nc;
    ctx->comps_cap = ncap;
  }
  ctx->comps[ctx->comps_count++] = (kmtl_gpu_completion_t){
      .queue_handle = batch->queue_handle,
      .client_id = batch->client_id,
      .seq = batch->seq,
      .status = exec_rc,
      .start_ns = start_ns,
      .end_ns = end_ns,
  };
  return exec_rc;
}

static int32_t null_poll_completions(void *vctx,
                                     kmtl_gpu_completion_t *out_comps,
                                     size_t max_comps,
                                     size_t *out_count) {
  null_ctx_t *ctx = (null_ctx_t *)vctx;
  if (!ctx || !out_count) return KMTL_ERR_INVAL;
  *out_count = 0u;
  if (ctx->comps_count == 0u || max_comps == 0u || !out_comps) return KMTL_OK;

  size_t take = (ctx->comps_count < max_comps) ? ctx->comps_count : max_comps;
  memcpy(out_comps, ctx->comps, take * sizeof(*out_comps));
  if (take < ctx->comps_count) {
    memmove(ctx->comps, ctx->comps + take, (ctx->comps_count - take) * sizeof(*out_comps));
  }
  ctx->comps_count -= take;
  *out_count = take;
  return KMTL_OK;
}

static int32_t null_export_dmabuf(void *vctx,
                                  void *res,
                                  bool is_texture,
                                  int *out_fd,
                                  uint64_t *out_modifier,
                                  uint32_t *out_stride) {
  (void)vctx;
  (void)res;
  (void)is_texture;
  if (out_fd) *out_fd = -1;
  if (out_modifier) *out_modifier = 0ULL;
  if (out_stride) *out_stride = 0u;
  return KMTL_ERR_UNSUPP;
}

static int32_t null_quiesce_drain(void *vctx, uint64_t timeout_ms) {
  (void)vctx;
  (void)timeout_ms;
  return KMTL_OK;
}

static int32_t null_get_stats(void *vctx, kmtl_gpu_stats_t *out_stats) {
  null_ctx_t *ctx = (null_ctx_t *)vctx;
  if (!ctx || !out_stats) return KMTL_ERR_INVAL;
  *out_stats = ctx->stats;
  return KMTL_OK;
}

static int32_t null_pso_info(void *vctx, void *vpso, kmtl_gpu_pso_info_t *out_info) {
  null_ctx_t *ctx = (null_ctx_t *)vctx;
  null_pso_t *p = (null_pso_t *)vpso;
  if (!ctx || !p || !out_info) return KMTL_ERR_INVAL;
  memset(out_info, 0, sizeof(*out_info));
  out_info->thread_execution_width = 32u;
  out_info->max_total_threads_per_threadgroup = p->max_tg ? p->max_tg : 1024u;
  out_info->static_threadgroup_memory_length = 0u;
  return KMTL_OK;
}

static int32_t null_runtime_info(void *vctx, kmtl_gpu_runtime_info_t *out_info) {
  null_ctx_t *ctx = (null_ctx_t *)vctx;
  if (!ctx || !out_info) return KMTL_ERR_INVAL;
  memset(out_info, 0, sizeof(*out_info));
  out_info->caps = KMTL_RT_CAP_SHM_ZERO_COPY | KMTL_RT_CAP_DMA_COHERENT;
  out_info->completion_fd = -1;
  return KMTL_OK;
}

static const kmtl_gpu_backend_ops_t g_null_ops = {
    .struct_size = (uint32_t)sizeof(kmtl_gpu_backend_ops_t),
    .abi_version = KMTL_GPU_BACKEND_ABI_VERSION,
    .name = "null",
    .probe = null_probe,
    .open = null_open,
    .close = null_close,
    .artifact_formats = null_artifact_formats,
    .buf_create = null_buf_create,
    .buf_destroy = null_buf_destroy,
    .buf_sync = null_buf_sync,
    .tex_create = null_tex_create,
    .tex_destroy = null_tex_destroy,
    .tex_xfer = null_tex_xfer,
    .pso_create = null_pso_create,
    .pso_destroy = null_pso_destroy,
    .submit_cb = null_submit_cb,
    .poll_completions = null_poll_completions,
    .export_dmabuf = null_export_dmabuf,
    .quiesce_drain = null_quiesce_drain,
    .get_stats = null_get_stats,
    .pso_info = null_pso_info,
    .wait_seq = NULL,
    .runtime_info = null_runtime_info,
};

const kmtl_gpu_backend_ops_t *kmtl_null_backend_ops(void) { return &g_null_ops; }
