/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Worker-side live GPU state checkpoint & restore (metal-state.kmst v1 TLV)
 * included by kido-vk-worker.c right before handle_rpc().
 */
#ifndef KIDO_VK_CKPT_IMPL_H
#define KIDO_VK_CKPT_IMPL_H

#define KMST_SINK_BUF_BYTES 65536u
#define KMST_MAX_TEX_SUBIMGS 65536u

typedef struct {
  int fd;          /* >= 0 for FD-streamed mode, < 0 for in-memory kmst_buf_t */
  kmst_buf_t *mem; /* non-NULL when fd < 0 */
  uint64_t mem_limit; /* > 0 hard cap in bytes when fd < 0 */
  uint64_t pos;
  uint64_t buf_off;
  size_t buf_len;
  uint8_t buf[KMST_SINK_BUF_BYTES];
  bool err;
  bool limit_hit;
} kmst_sink_t;

static void kmst_sink_init_fd(kmst_sink_t *s, int fd) {
  memset(s, 0, sizeof(*s));
  s->fd = fd;
}

static void kmst_sink_init_mem(kmst_sink_t *s, kmst_buf_t *mem, uint64_t mem_limit) {
  memset(s, 0, sizeof(*s));
  s->fd = -1;
  s->mem = mem;
  s->mem_limit = mem_limit;
  s->pos = mem ? (uint64_t)mem->len : 0ULL;
}

static bool kmst_sink_flush(kmst_sink_t *s) {
  if (!s || s->err) return false;
  if (s->fd >= 0 && s->buf_len > 0) {
    if (!pwrite_full(s->fd, s->buf, s->buf_len, s->buf_off)) {
      s->err = true;
      return false;
    }
    s->buf_off += (uint64_t)s->buf_len;
    s->buf_len = 0;
  }
  return true;
}

static bool kmst_sink_write(kmst_sink_t *s, const void *data, size_t len) {
  if (!s || s->err) return false;
  if (len == 0) return true;
  if (!data) {
    s->err = true;
    return false;
  }
  if (s->fd < 0) {
    if (s->mem_limit > 0 && ((uint64_t)len > s->mem_limit || s->pos > s->mem_limit - (uint64_t)len)) {
      s->limit_hit = true;
      s->err = true;
      return false;
    }
    if (!kmst_w_bytes(s->mem, data, len)) {
      s->err = true;
      return false;
    }
    s->pos = (uint64_t)s->mem->len;
    return true;
  }
  if (s->pos > UINT64_MAX - (uint64_t)len) {
    s->err = true;
    return false;
  }
  if (s->buf_len == 0) s->buf_off = s->pos;
  if (len <= sizeof(s->buf) - s->buf_len) {
    memcpy(s->buf + s->buf_len, data, len);
    s->buf_len += len;
    s->pos += (uint64_t)len;
    return true;
  }
  if (!kmst_sink_flush(s)) return false;
  if (len >= sizeof(s->buf)) {
    if (!pwrite_full(s->fd, data, len, s->pos)) {
      s->err = true;
      return false;
    }
    s->pos += (uint64_t)len;
    s->buf_off = s->pos;
    return true;
  }
  memcpy(s->buf, data, len);
  s->buf_off = s->pos;
  s->buf_len = len;
  s->pos += (uint64_t)len;
  return true;
}

static bool kmst_sink_w_u8(kmst_sink_t *s, uint8_t v) { return kmst_sink_write(s, &v, sizeof(v)); }
static bool kmst_sink_w_u32(kmst_sink_t *s, uint32_t v) { return kmst_sink_write(s, &v, sizeof(v)); }
static bool kmst_sink_w_u64(kmst_sink_t *s, uint64_t v) { return kmst_sink_write(s, &v, sizeof(v)); }

static bool kmst_sink_w_str(kmst_sink_t *s, const char *str) {
  if (!str || str[0] == '\0') return kmst_sink_w_u32(s, 0u);
  size_t slen = strlen(str);
  if (slen > KMST_MAX_STR_LEN) slen = KMST_MAX_STR_LEN;
  return kmst_sink_w_u32(s, (uint32_t)slen) && kmst_sink_write(s, str, slen);
}

static bool kmst_sink_patch(kmst_sink_t *s, uint64_t off, const void *data, size_t len) {
  if (!s || s->err) return false;
  if (len == 0) return true;
  if (!data || off > s->pos || (uint64_t)len > s->pos - off) {
    s->err = true;
    return false;
  }
  if (s->fd < 0) {
    memcpy(s->mem->data + off, data, len);
    return true;
  }
  if (!kmst_sink_flush(s)) return false;
  if (!pwrite_full(s->fd, data, len, off)) {
    s->err = true;
    return false;
  }
  return true;
}

static bool kmst_sink_write_zeros(kmst_sink_t *s, uint64_t count) {
  static const uint8_t zbuf[KMST_SINK_BUF_BYTES];
  while (count > 0) {
    size_t chunk = (count > sizeof(zbuf)) ? sizeof(zbuf) : (size_t)count;
    if (!kmst_sink_write(s, zbuf, chunk)) return false;
    count -= (uint64_t)chunk;
  }
  return true;
}

static bool kmst_sink_sec_begin(kmst_sink_t *s, uint32_t type, uint64_t *hdr_off, uint64_t *pay_off) {
  *hdr_off = s->pos;
  kmst_sec_hdr_t sh = {.type = type, .count = 0u, .payload_bytes = 0ULL};
  if (!kmst_sink_write(s, &sh, sizeof(sh))) return false;
  *pay_off = s->pos;
  return true;
}

static bool kmst_sink_sec_end(kmst_sink_t *s,
                              uint32_t type,
                              uint32_t count,
                              uint64_t hdr_off,
                              uint64_t pay_off,
                              uint32_t *sec_count_io) {
  if (!sec_count_io || s->pos < pay_off) return false;
  kmst_sec_hdr_t sh = {
      .type = type,
      .count = count,
      .payload_bytes = s->pos - pay_off,
  };
  if (!kmst_sink_patch(s, hdr_off, &sh, sizeof(sh))) return false;
  (*sec_count_io)++;
  return true;
}

typedef struct {
  uint32_t aspect_code; /* 0=color, 1=depth, 2=stencil */
  VkImageAspectFlags vk_aspect;
  uint32_t w, h, d;
  uint32_t block_w, block_h;
  uint64_t bw, bh;
  uint64_t bpr, bpi, total_bytes;
} ckpt_subimg_t;

static uint32_t ckpt_tex_aspect_count(const kido_vk_pixfmt_t *pf) {
  return (pf->is_depth && pf->is_stencil) ? 2u : 1u;
}

static bool ckpt_compute_subimg(uint32_t mtl_tex_type,
                                uint32_t base_w,
                                uint32_t base_h,
                                uint32_t base_d,
                                const kido_vk_pixfmt_t *pf,
                                uint32_t mip,
                                uint32_t aspect_idx,
                                ckpt_subimg_t *out) {
  if (mip >= 32u) return false;
  uint32_t mw = base_w >> mip;
  uint32_t mh = base_h >> mip;
  uint32_t md = (mtl_tex_type == 7u) ? (base_d >> mip) : 1u;
  if (mw == 0) mw = 1u;
  if (mh == 0) mh = 1u;
  if (md == 0) md = 1u;

  uint32_t acode = 0u;
  VkImageAspectFlags vk_asp = VK_IMAGE_ASPECT_COLOR_BIT;
  uint32_t bpb = pf->block_bytes;
  if (pf->is_depth && pf->is_stencil) {
    if (aspect_idx == 0u) {
      acode = 1u;
      vk_asp = VK_IMAGE_ASPECT_DEPTH_BIT;
      bpb = 4u;
    } else {
      acode = 2u;
      vk_asp = VK_IMAGE_ASPECT_STENCIL_BIT;
      bpb = 1u;
    }
  } else if (pf->is_depth) {
    acode = 1u;
    vk_asp = VK_IMAGE_ASPECT_DEPTH_BIT;
  } else if (pf->is_stencil) {
    acode = 2u;
    vk_asp = VK_IMAGE_ASPECT_STENCIL_BIT;
    bpb = 1u;
  }

  if (pf->block_w == 0 || pf->block_h == 0) return false;
  uint64_t bw = ((uint64_t)mw + pf->block_w - 1ULL) / pf->block_w;
  uint64_t bh = ((uint64_t)mh + pf->block_h - 1ULL) / pf->block_h;
  if (bpb == 0 || bw > UINT64_MAX / bpb) return false;
  uint64_t bpr = bw * bpb;
  if (bh > UINT64_MAX / bpr) return false;
  uint64_t bpi = bpr * bh;
  if (md > UINT64_MAX / bpi) return false;
  uint64_t total = bpi * md;
  if (total == 0) return false;

  out->aspect_code = acode;
  out->vk_aspect = vk_asp;
  out->w = mw;
  out->h = mh;
  out->d = md;
  out->block_w = pf->block_w;
  out->block_h = pf->block_h;
  out->bw = bw;
  out->bh = bh;
  out->bpr = bpr;
  out->bpi = bpi;
  out->total_bytes = total;
  return true;
}

static bool ckpt_tex_xfer_slab(worker_t *w,
                               vk_image_backing_t *bk,
                               uint32_t abs_slice,
                               uint32_t mip,
                               VkImageAspectFlags aspect,
                               uint32_t y_off,
                               uint32_t y_ext,
                               uint32_t z_off,
                               uint32_t z_ext,
                               uint32_t w_ext,
                               VkBuffer xfer_buf,
                               bool is_upload,
                               bool *out_gpu_fatal) {
  if (w->aux_gpu_fault) {
    if (out_gpu_fatal) *out_gpu_fatal = true;
    return false;
  }
  VkCommandBuffer cb = w->aux_cmd_buf;
  VkFence fence = w->aux_fence;
  vkResetCommandBuffer(cb, 0);
  VkCommandBufferBeginInfo cbbi = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
      .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
  };
  if (vkBeginCommandBuffer(cb, &cbbi) != VK_SUCCESS) return false;
  VkImageLayout xfer_layout =
      is_upload ? VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL : VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
  cmd_transition_image(w, cb, bk, mip, 1u, xfer_layout);
  VkBufferImageCopy reg = {
      .bufferOffset = 0,
      .bufferRowLength = 0,
      .bufferImageHeight = 0,
      .imageSubresource = {
          .aspectMask = aspect,
          .mipLevel = mip,
          .baseArrayLayer = abs_slice,
          .layerCount = 1u,
      },
      .imageOffset = {0, (int32_t)y_off, (int32_t)z_off},
      .imageExtent = {w_ext, y_ext, z_ext},
  };
  if (is_upload) {
    vkCmdCopyBufferToImage(cb, xfer_buf, bk->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &reg);
  } else {
    vkCmdCopyImageToBuffer(cb, bk->image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, xfer_buf, 1u, &reg);
  }
  if (!submit_oneshot_sync_cmd(w, cb, fence)) {
    if (out_gpu_fatal) *out_gpu_fatal = true;
    return false;
  }
  return true;
}

static bool ckpt_stream_subimg_out(worker_t *w,
                                   kmst_sink_t *sink,
                                   vk_image_backing_t *bk,
                                   uint32_t mtl_tex_type,
                                   uint32_t slice,
                                   uint32_t mip,
                                   const ckpt_subimg_t *si,
                                   bool *out_gpu_fatal) {
  uint32_t abs_slice = (mtl_tex_type == 7u) ? 0u : slice;
  VkBuffer xfer_buf = w->xfer_staging_buf;
  VkDeviceMemory xfer_mem = VK_NULL_HANDLE;
  uint8_t *xfer_ptr = w->xfer_staging_ptr;
  uint64_t slab_bytes = w->slot_staging_bytes;
  bool owned_tmp = false;
  bool gpu_fatal = false;

  /* Only allocate a temporary 1-row staging buffer if a single block-row exceeds slot_staging_bytes. */
  if (si->bpr > slab_bytes) {
    uint64_t row_alloc = align_up(si->bpr, 4096u);
    void *mapped = NULL;
    if (row_alloc == 0 || !alloc_host_visible_vk_buffer(w, row_alloc, &xfer_buf, &xfer_mem, &mapped)) {
      return false;
    }
    xfer_ptr = (uint8_t *)mapped;
    slab_bytes = row_alloc;
    owned_tmp = true;
  }

  uint64_t kind_off = sink->pos;
  bool ok = kmst_sink_w_u8(sink, (uint8_t)KMST_DATA_ZERO) && kmst_sink_w_u64(sink, 0ULL);
  bool all_zero = true;
  uint64_t zero_prefix = 0ULL;

  #define EMIT_SLAB(SLAB_BYTES)                                                         \
    do {                                                                                \
      uint64_t sb_ = (SLAB_BYTES);                                                      \
      if (all_zero) {                                                                   \
        if (kmst_is_all_zero(xfer_ptr, (size_t)sb_)) {                                  \
          zero_prefix += sb_;                                                           \
        } else {                                                                        \
          all_zero = false;                                                             \
          uint8_t hdr9_[9];                                                             \
          hdr9_[0] = (uint8_t)KMST_DATA_RAW;                                            \
          memcpy(hdr9_ + 1, &si->total_bytes, 8u);                                      \
          if (!kmst_sink_patch(sink, kind_off, hdr9_, sizeof(hdr9_)) ||                 \
              (zero_prefix > 0 && !kmst_sink_write_zeros(sink, zero_prefix)) ||         \
              !kmst_sink_write(sink, xfer_ptr, (size_t)sb_)) {                          \
            ok = false;                                                                 \
          }                                                                             \
        }                                                                               \
      } else {                                                                          \
        if (!kmst_sink_write(sink, xfer_ptr, (size_t)sb_)) ok = false;                  \
      }                                                                                 \
    } while (0)

  if (ok && si->total_bytes <= slab_bytes) {
    ok = ckpt_tex_xfer_slab(w, bk, abs_slice, mip, si->vk_aspect, 0u, si->h, 0u, si->d, si->w, xfer_buf, false,
                            &gpu_fatal);
    if (ok) EMIT_SLAB(si->total_bytes);
  } else if (ok && si->bpi <= slab_bytes) {
    uint32_t max_z = (uint32_t)(slab_bytes / si->bpi);
    if (max_z == 0) max_z = 1u;
    for (uint32_t z = 0; z < si->d && ok; ) {
      uint32_t cz = si->d - z;
      if (cz > max_z) cz = max_z;
      ok = ckpt_tex_xfer_slab(w, bk, abs_slice, mip, si->vk_aspect, 0u, si->h, z, cz, si->w, xfer_buf, false,
                              &gpu_fatal);
      if (ok) EMIT_SLAB((uint64_t)cz * si->bpi);
      z += cz;
    }
  } else if (ok) {
    uint64_t max_brows = slab_bytes / si->bpr;
    if (max_brows == 0) max_brows = 1ULL;
    for (uint32_t z = 0; z < si->d && ok; z++) {
      for (uint64_t brow = 0; brow < si->bh && ok; ) {
        uint64_t cb = si->bh - brow;
        if (cb > max_brows) cb = max_brows;
        uint32_t y_off = (uint32_t)(brow * si->block_h);
        uint64_t y_end = (brow + cb) * si->block_h;
        if (y_end > si->h) y_end = si->h;
        uint32_t y_ext = (uint32_t)(y_end - y_off);
        ok = ckpt_tex_xfer_slab(w, bk, abs_slice, mip, si->vk_aspect, y_off, y_ext, z, 1u, si->w, xfer_buf, false,
                                &gpu_fatal);
        if (ok) EMIT_SLAB(cb * si->bpr);
        brow += cb;
      }
    }
  }
  #undef EMIT_SLAB

  if (gpu_fatal && out_gpu_fatal) *out_gpu_fatal = true;
  if (owned_tmp) {
    if ((!gpu_fatal && !w->aux_gpu_fault) || vkDeviceWaitIdle(w->device) == VK_SUCCESS) {
      vkUnmapMemory(w->device, xfer_mem);
      vkDestroyBuffer(w->device, xfer_buf, NULL);
      vkFreeMemory(w->device, xfer_mem, NULL);
    }
  }
  return ok;
}

static bool ckpt_upload_subimg_chunked(worker_t *w,
                                       vk_image_backing_t *bk,
                                       uint32_t mtl_tex_type,
                                       uint32_t slice,
                                       uint32_t mip,
                                       const ckpt_subimg_t *si,
                                       const uint8_t *raw,
                                       bool *out_gpu_fatal) {
  uint32_t abs_slice = (mtl_tex_type == 7u) ? 0u : slice;
  VkBuffer xfer_buf = w->xfer_staging_buf;
  VkDeviceMemory xfer_mem = VK_NULL_HANDLE;
  uint8_t *xfer_ptr = w->xfer_staging_ptr;
  uint64_t slab_bytes = w->slot_staging_bytes;
  bool owned_tmp = false;
  bool gpu_fatal = false;

  if (si->bpr > slab_bytes) {
    uint64_t row_alloc = align_up(si->bpr, 4096u);
    void *mapped = NULL;
    if (row_alloc == 0 || !alloc_host_visible_vk_buffer(w, row_alloc, &xfer_buf, &xfer_mem, &mapped)) {
      return false;
    }
    xfer_ptr = (uint8_t *)mapped;
    slab_bytes = row_alloc;
    owned_tmp = true;
  }

  if (!raw) {
    uint64_t zlen = (si->total_bytes < slab_bytes) ? si->total_bytes : slab_bytes;
    memset(xfer_ptr, 0, (size_t)zlen);
  }

  bool ok = true;
  if (si->total_bytes <= slab_bytes) {
    if (raw) memcpy(xfer_ptr, raw, (size_t)si->total_bytes);
    ok = ckpt_tex_xfer_slab(w, bk, abs_slice, mip, si->vk_aspect, 0u, si->h, 0u, si->d, si->w, xfer_buf, true,
                            &gpu_fatal);
  } else if (si->bpi <= slab_bytes) {
    uint32_t max_z = (uint32_t)(slab_bytes / si->bpi);
    if (max_z == 0) max_z = 1u;
    uint64_t src_off = 0ULL;
    for (uint32_t z = 0; z < si->d && ok; ) {
      uint32_t cz = si->d - z;
      if (cz > max_z) cz = max_z;
      uint64_t chunk_bytes = (uint64_t)cz * si->bpi;
      if (raw) memcpy(xfer_ptr, raw + src_off, (size_t)chunk_bytes);
      ok = ckpt_tex_xfer_slab(w, bk, abs_slice, mip, si->vk_aspect, 0u, si->h, z, cz, si->w, xfer_buf, true,
                              &gpu_fatal);
      src_off += chunk_bytes;
      z += cz;
    }
  } else {
    uint64_t max_brows = slab_bytes / si->bpr;
    if (max_brows == 0) max_brows = 1ULL;
    uint64_t src_off = 0ULL;
    for (uint32_t z = 0; z < si->d && ok; z++) {
      for (uint64_t brow = 0; brow < si->bh && ok; ) {
        uint64_t cb = si->bh - brow;
        if (cb > max_brows) cb = max_brows;
        uint32_t y_off = (uint32_t)(brow * si->block_h);
        uint64_t y_end = (brow + cb) * si->block_h;
        if (y_end > si->h) y_end = si->h;
        uint32_t y_ext = (uint32_t)(y_end - y_off);
        uint64_t chunk_bytes = cb * si->bpr;
        if (raw) memcpy(xfer_ptr, raw + src_off, (size_t)chunk_bytes);
        ok = ckpt_tex_xfer_slab(w, bk, abs_slice, mip, si->vk_aspect, y_off, y_ext, z, 1u, si->w, xfer_buf, true,
                                &gpu_fatal);
        src_off += chunk_bytes;
        brow += cb;
      }
    }
  }

  if (gpu_fatal && out_gpu_fatal) *out_gpu_fatal = true;
  if (owned_tmp) {
    if ((!gpu_fatal && !w->aux_gpu_fault) || vkDeviceWaitIdle(w->device) == VK_SUCCESS) {
      vkUnmapMemory(w->device, xfer_mem);
      vkDestroyBuffer(w->device, xfer_buf, NULL);
      vkFreeMemory(w->device, xfer_mem, NULL);
    }
  }
  return ok;
}

static bool ckpt_emit_tex_pixels(worker_t *w,
                                 kmst_sink_t *sink,
                                 vk_image_backing_t *bk,
                                 const struct kmtl_texture_desc *td,
                                 bool *out_gpu_fatal) {
  if (!bk || !bk->image || td->storage_mode == KMTL_STORAGE_MODE_MEMORYLESS || bk->sample_count > 1u) {
    return kmst_sink_w_u32(sink, 0u);
  }
  kido_vk_pixfmt_t pf;
  if (!kido_vk_map_pixel_format(td->pixel_format, w->fallback_d32s8, &pf)) {
    return kmst_sink_w_u32(sink, 0u);
  }
  uint32_t slices = bk->array_layers ? bk->array_layers : 1u;
  uint32_t mips = bk->mip_levels ? bk->mip_levels : 1u;
  uint32_t aspects = ckpt_tex_aspect_count(&pf);
  uint32_t total_subs = slices * mips * aspects;
  if (!kmst_sink_w_u32(sink, total_subs)) return false;

  for (uint32_t s = 0; s < slices; s++) {
    for (uint32_t m = 0; m < mips; m++) {
      for (uint32_t a = 0; a < aspects; a++) {
        ckpt_subimg_t si;
        if (!ckpt_compute_subimg(td->texture_type, bk->width, bk->height, bk->depth, &pf, m, a, &si)) {
          return false;
        }
        if (!kmst_sink_w_u32(sink, s) || !kmst_sink_w_u32(sink, m) || !kmst_sink_w_u32(sink, si.aspect_code) ||
            !kmst_sink_w_u32(sink, si.w) || !kmst_sink_w_u32(sink, si.h) || !kmst_sink_w_u32(sink, si.d) ||
            !kmst_sink_w_u64(sink, si.bpr) || !kmst_sink_w_u64(sink, si.bpi)) {
          return false;
        }
        if (m < 16u && bk->mip_layouts[m] == VK_IMAGE_LAYOUT_UNDEFINED) {
          if (!kmst_sink_w_u8(sink, (uint8_t)KMST_DATA_NONE) || !kmst_sink_w_u64(sink, 0ULL)) return false;
          continue;
        }
        if (!ckpt_stream_subimg_out(w, sink, bk, td->texture_type, s, m, &si, out_gpu_fatal)) {
          return false;
        }
      }
    }
  }
  return true;
}

typedef struct {
  vk_lib_blob_t **items;
  size_t count;
  size_t cap;
} ckpt_lib_set_t;

typedef struct {
  vk_fn_spec_t **items;
  size_t count;
  size_t cap;
} ckpt_fn_set_t;

static bool ckpt_lib_set_add(ckpt_lib_set_t *set, vk_lib_blob_t *b) {
  if (!b) return true;
  for (size_t i = 0; i < set->count; i++) {
    if (memcmp(set->items[i]->sha256, b->sha256, KMST_SHA256_LEN) == 0) return true;
  }
  if (set->count == set->cap) {
    size_t ncap = set->cap ? set->cap * 2u : 16u;
    vk_lib_blob_t **ni = realloc(set->items, ncap * sizeof(*ni));
    if (!ni) return false;
    set->items = ni;
    set->cap = ncap;
  }
  set->items[set->count++] = b;
  return true;
}

static bool ckpt_fn_set_add(ckpt_lib_set_t *lset, ckpt_fn_set_t *fset, vk_fn_spec_t *s) {
  if (!s) return true;
  if (!ckpt_lib_set_add(lset, s->lib_blob)) return false;
  for (size_t i = 0; i < fset->count; i++) {
    if (memcmp(fset->items[i]->sha256, s->sha256, KMST_SHA256_LEN) == 0) return true;
  }
  if (fset->count == fset->cap) {
    size_t ncap = fset->cap ? fset->cap * 2u : 32u;
    vk_fn_spec_t **ni = realloc(fset->items, ncap * sizeof(*ni));
    if (!ni) return false;
    fset->items = ni;
    fset->cap = ncap;
  }
  fset->items[fset->count++] = s;
  return true;
}

static bool ckpt_quiesce_worker(worker_t *w,
                                const struct kmtl_req_hdr *req,
                                uint32_t out_cap,
                                bool *out_keep_alive) {
  *out_keep_alive = false;
  uint64_t timeout_ms = 0;
  if (req->handle == UINT64_MAX) {
    timeout_ms = 0;
  } else if (req->handle > 0) {
    timeout_ms = req->handle;
  } else if (w->drain_timeout_explicit) {
    timeout_ms = w->drain_timeout_ms;
  } else {
    timeout_ms = 0;
  }
  bool timed_out = false;
  if (!drain_all_inflight_timeout(w, timeout_ms, &timed_out)) {
    if (timed_out) {
      *out_keep_alive = send_err(w->sock_fd, KMTL_ERR_BUSY, "GPU drain timed out during checkpoint", out_cap);
      return false;
    }
    send_err(w->sock_fd, KMTL_ERR_GPU, "failed to quiesce in-flight GPU work for checkpoint", out_cap);
    return false;
  }
  if (!flush_gpu_dirty_buffers(w, 0u)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "failed to flush GPU-dirty buffers for checkpoint", out_cap);
    return false;
  }
  publish_all_pending_completions(w);
  if (w->queue) (void)vkQueueWaitIdle(w->queue);
  return true;
}

static bool ckpt_serialize_to_sink(worker_t *w,
                                   const struct kmtl_req_hdr *req,
                                   kmst_sink_t *sink,
                                   bool *out_gpu_fatal) {
  uint32_t slot_id = (uint32_t)req->arg0;
  uint32_t slot_gen = (uint32_t)(req->arg1 >> 32);
  if (slot_gen == 0u) slot_gen = 1u;
  uint32_t allow_gfx = (uint32_t)(req->arg1 & 2ULL) ? 2u : (w->has_graphics ? 2u : 0u);

  /* Deduplicate referenced library blobs and function specs. */
  ckpt_lib_set_t lset = {0};
  ckpt_fn_set_t fset = {0};
  bool ok = true;
  for (size_t i = 0; i < w->libraries_cap && ok; i++) {
    if (w->libraries[i].active) ok = ckpt_lib_set_add(&lset, w->libraries[i].blob);
  }
  for (size_t i = 0; i < w->functions_cap && ok; i++) {
    if (w->functions[i].active) ok = ckpt_fn_set_add(&lset, &fset, w->functions[i].spec);
  }
  for (size_t i = 0; i < w->pipelines_cap && ok; i++) {
    if (w->pipelines[i].active && !w->pipelines[i].pending_destroy) {
      ok = ckpt_fn_set_add(&lset, &fset, w->pipelines[i].fn_spec);
    }
  }
  for (size_t i = 0; i < w->render_pipelines_cap && ok; i++) {
    if (w->render_pipelines[i].active && !w->render_pipelines[i].pending_destroy) {
      ok = ckpt_fn_set_add(&lset, &fset, w->render_pipelines[i].vtx_spec) &&
           ckpt_fn_set_add(&lset, &fset, w->render_pipelines[i].frag_spec);
    }
  }
  if (!ok) {
    free(lset.items);
    free(fset.items);
    return false;
  }

  /* Serialize KMST v1 header placeholder + TLV sections directly into sink. */
  kmst_header_t hdr;
  memset(&hdr, 0, sizeof(hdr));
  hdr.magic = KMST_MAGIC;
  hdr.version = KMST_VERSION;
  hdr.host_page_size = w->host_page_size;
  hdr.shm_limit_bytes = w->shm_size;
  hdr.next_handle = w->next_handle;
  uint64_t hdr_base = sink->pos;
  ok = kmst_sink_write(sink, &hdr, sizeof(hdr));
  uint32_t sec_count = 0u;
  uint64_t sh_off = 0, sp_off = 0;

  /* KMST_SEC_CLIENTS */
  if (ok && kmst_sink_sec_begin(sink, KMST_SEC_CLIENTS, &sh_off, &sp_off)) {
    uint32_t cnt = 0;
    for (size_t i = 0; i < w->clients_cap && ok; i++) {
      const vk_client_t *c = &w->clients[i];
      if (!c->active) continue;
      bool has_cp = (c->comp_len > 0 && c->comp_slot_count > 0);
      uint32_t cflags = allow_gfx | (has_cp ? 8u : 0u);
      ok = kmst_sink_w_u32(sink, c->client_id) &&
           kmst_sink_w_u32(sink, slot_id) &&
           kmst_sink_w_u32(sink, slot_gen) &&
           kmst_sink_w_u32(sink, cflags) &&
           kmst_sink_w_u64(sink, 0u);
      if (ok && has_cp) {
        ok = kmst_sink_w_u64(sink, c->comp_shm_off) &&
             kmst_sink_w_u64(sink, c->comp_len) &&
             kmst_sink_w_u32(sink, c->comp_slot_count) &&
             kmst_sink_w_u64(sink, c->comp_used_mask) &&
             kmst_sink_write(sink, c->comp_slot_gen, sizeof(c->comp_slot_gen));
      }
      cnt++;
    }
    if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_CLIENTS, cnt, sh_off, sp_off, &sec_count);
  } else {
    ok = false;
  }

  /* KMST_SEC_LIB_BLOBS */
  if (ok && kmst_sink_sec_begin(sink, KMST_SEC_LIB_BLOBS, &sh_off, &sp_off)) {
    for (size_t i = 0; i < lset.count && ok; i++) {
      const vk_lib_blob_t *b = lset.items[i];
      ok = kmst_sink_write(sink, b->sha256, KMST_SHA256_LEN) &&
           kmst_sink_w_u32(sink, b->kind) &&
           kmst_sink_w_u64(sink, (uint64_t)b->payload_len) &&
           kmst_sink_write(sink, b->payload, b->payload_len);
    }
    if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_LIB_BLOBS, (uint32_t)lset.count, sh_off, sp_off, &sec_count);
  } else {
    ok = false;
  }

  /* KMST_SEC_FN_SPECS */
  if (ok && kmst_sink_sec_begin(sink, KMST_SEC_FN_SPECS, &sh_off, &sp_off)) {
    uint8_t zero_h[KMST_SHA256_LEN] = {0};
    for (size_t i = 0; i < fset.count && ok; i++) {
      const vk_fn_spec_t *s = fset.items[i];
      ok = kmst_sink_write(sink, s->sha256, KMST_SHA256_LEN) &&
           kmst_sink_write(sink, s->lib_blob ? s->lib_blob->sha256 : zero_h, KMST_SHA256_LEN) &&
           kmst_sink_w_str(sink, s->name) &&
           kmst_sink_w_u64(sink, (uint64_t)s->payload_len) &&
           kmst_sink_write(sink, s->payload, s->payload_len);
    }
    if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_FN_SPECS, (uint32_t)fset.count, sh_off, sp_off, &sec_count);
  } else {
    ok = false;
  }

  /* KMST_SEC_VK_SPIRV (pre-compiled SPIR-V cache for instant fork restore) */
  if (ok) {
    uint32_t spv_total = 0;
    for (size_t i = 0; i < fset.count; i++) {
      if (fset.items[i]->spirv && fset.items[i]->spirv_bytes > 0) spv_total++;
    }
    if (spv_total > 0) {
      ok = kmst_sink_sec_begin(sink, KMST_SEC_VK_SPIRV, &sh_off, &sp_off);
      for (size_t i = 0; i < fset.count && ok; i++) {
        const vk_fn_spec_t *s = fset.items[i];
        if (!s->spirv || s->spirv_bytes == 0) continue;
        ok = kmst_sink_write(sink, s->sha256, KMST_SHA256_LEN) &&
             kmst_sink_w_u32(sink, s->fn_type) &&
             kmst_sink_w_u8(sink, s->is_binary ? 1u : 0u) &&
             kmst_sink_w_u32(sink, s->binding_mask) &&
             kmst_sink_w_u32(sink, s->readonly_mask) &&
             kmst_sink_w_u64(sink, (uint64_t)s->spirv_bytes) &&
             kmst_sink_write(sink, s->spirv, s->spirv_bytes);
      }
      if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_VK_SPIRV, spv_total, sh_off, sp_off, &sec_count);
    }
  }

  /* KMST_SEC_LIBRARIES */
  if (ok && kmst_sink_sec_begin(sink, KMST_SEC_LIBRARIES, &sh_off, &sp_off)) {
    uint32_t cnt = 0;
    for (size_t i = 0; i < w->libraries_cap && ok; i++) {
      const vk_library_t *l = &w->libraries[i];
      if (!l->active || !l->blob) continue;
      ok = kmst_sink_w_u64(sink, l->handle) &&
           kmst_sink_w_u32(sink, l->client_id) &&
           kmst_sink_write(sink, l->blob->sha256, KMST_SHA256_LEN);
      cnt++;
    }
    if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_LIBRARIES, cnt, sh_off, sp_off, &sec_count);
  } else {
    ok = false;
  }

  /* KMST_SEC_FUNCTIONS */
  if (ok && kmst_sink_sec_begin(sink, KMST_SEC_FUNCTIONS, &sh_off, &sp_off)) {
    uint32_t cnt = 0;
    for (size_t i = 0; i < w->functions_cap && ok; i++) {
      const vk_function_t *f = &w->functions[i];
      if (!f->active || !f->spec) continue;
      ok = kmst_sink_w_u64(sink, f->handle) &&
           kmst_sink_w_u32(sink, f->client_id) &&
           kmst_sink_write(sink, f->spec->sha256, KMST_SHA256_LEN) &&
           kmst_sink_w_str(sink, f->name);
      cnt++;
    }
    if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_FUNCTIONS, cnt, sh_off, sp_off, &sec_count);
  } else {
    ok = false;
  }

  /* KMST_SEC_COMPUTE_PSOS */
  if (ok && kmst_sink_sec_begin(sink, KMST_SEC_COMPUTE_PSOS, &sh_off, &sp_off)) {
    uint32_t cnt = 0;
    for (size_t i = 0; i < w->pipelines_cap && ok; i++) {
      const vk_pipeline_t *p = &w->pipelines[i];
      if (!p->active || p->pending_destroy || !p->fn_spec) continue;
      ok = kmst_sink_w_u64(sink, p->handle) &&
           kmst_sink_w_u32(sink, p->client_id) &&
           kmst_sink_write(sink, p->fn_spec->sha256, KMST_SHA256_LEN) &&
           kmst_sink_w_u64(sink, (uint64_t)p->max_tg) &&
           kmst_sink_w_u64(sink, p->pso_flags) &&
           kmst_sink_w_str(sink, p->fn_spec->name);
      cnt++;
    }
    if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_COMPUTE_PSOS, cnt, sh_off, sp_off, &sec_count);
  } else {
    ok = false;
  }

  /* KMST_SEC_QUEUES */
  if (ok && kmst_sink_sec_begin(sink, KMST_SEC_QUEUES, &sh_off, &sp_off)) {
    uint32_t cnt = 0;
    for (size_t i = 0; i < w->queues_cap && ok; i++) {
      const vk_queue_t *q = &w->queues[i];
      if (!q->active) continue;
      ok = kmst_sink_w_u64(sink, q->handle) &&
           kmst_sink_w_u32(sink, q->client_id) &&
           kmst_sink_w_u32(sink, q->comp_slot_idx) &&
           kmst_sink_w_u32(sink, q->comp_gen) &&
           kmst_sink_w_u64(sink, q->submitted_seq) &&
           kmst_sink_w_u64(sink, q->completed_seq) &&
           kmst_sink_w_u64(sink, 0u) && /* fast_error_seq */
           kmst_sink_w_u64(sink, q->last_start_ns) &&
           kmst_sink_w_u64(sink, q->last_end_ns) &&
           kmst_sink_write(sink, q->timings, sizeof(q->timings)) &&
           kmst_sink_w_u32(sink, 0u); /* err_cnt */
      cnt++;
    }
    if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_QUEUES, cnt, sh_off, sp_off, &sec_count);
  } else {
    ok = false;
  }

  /* KMST_SEC_BUFFERS + KMST_SEC_VK_BUF_META */
  if (ok) {
    uint32_t cnt = 0;
    ok = kmst_sink_sec_begin(sink, KMST_SEC_BUFFERS, &sh_off, &sp_off);
    for (size_t i = 0; i < w->buffers_cap && ok; i++) {
      const vk_buffer_t *b = &w->buffers[i];
      if (!b->active || b->pending_destroy) continue;
      ok = kmst_sink_w_u64(sink, b->handle) &&
           kmst_sink_w_u32(sink, b->client_id) &&
           kmst_sink_w_u32(sink, slot_id) &&
           kmst_sink_w_u32(sink, 0u) && /* BAR4-backed buffer */
           kmst_sink_w_u64(sink, b->resource_options) &&
           kmst_sink_w_u64(sink, b->shm_offset) &&
           kmst_sink_w_u64(sink, b->aligned_len) &&
           kmst_sink_w_u64(sink, b->requested_len) &&
           kmst_sink_w_u8(sink, (uint8_t)KMST_DATA_NONE) &&
           kmst_sink_w_u64(sink, 0u);
      cnt++;
    }
    if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_BUFFERS, cnt, sh_off, sp_off, &sec_count);
    if (ok && cnt > 0) {
      ok = kmst_sink_sec_begin(sink, KMST_SEC_VK_BUF_META, &sh_off, &sp_off);
      for (size_t i = 0; i < w->buffers_cap && ok; i++) {
        const vk_buffer_t *b = &w->buffers[i];
        if (!b->active || b->pending_destroy) continue;
        ok = kmst_sink_w_u64(sink, b->handle) &&
             kmst_sink_w_u32(sink, b->client_id) &&
             kmst_sink_w_u64(sink, b->shm_len ? b->shm_len : b->aligned_len);
      }
      if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_VK_BUF_META, cnt, sh_off, sp_off, &sec_count);
    }
  }

  /* KMST_SEC_TEXTURES (detached parents first, then canonical roots, then views) */
  if (ok && kmst_sink_sec_begin(sink, KMST_SEC_TEXTURES, &sh_off, &sp_off)) {
    uint32_t cnt = 0;
    typedef struct {
      vk_image_backing_t *bk;
      uint64_t syn_id;
      uint32_t owner_cid;
    } det_par_t;
    det_par_t *dets = NULL;
    size_t det_cnt = 0;
    size_t det_cap = 0;
    uint64_t next_syn = (1ULL << 62);

    for (size_t i = 0; i < w->textures_cap && ok; i++) {
      const vk_texture_t *t = &w->textures[i];
      if (!t->active || t->pending_destroy || !t->is_view || !t->backing) continue;
      if (find_texture(w, t->desc.parent_handle, t->client_id) != NULL) continue;
      bool exists = false;
      for (size_t j = 0; j < det_cnt; j++) {
        if (dets[j].bk == t->backing) { exists = true; break; }
      }
      if (exists) continue;
      if (det_cnt == det_cap) {
        size_t ncap = det_cap ? det_cap * 2u : 8u;
        det_par_t *nd = realloc(dets, ncap * sizeof(*nd));
        if (!nd) { ok = false; break; }
        dets = nd;
        det_cap = ncap;
      }
      dets[det_cnt].bk = t->backing;
      dets[det_cnt].syn_id = next_syn++;
      dets[det_cnt].owner_cid = t->client_id;
      det_cnt++;
    }

    for (size_t i = 0; i < det_cnt && ok; i++) {
      struct kmtl_texture_desc td = dets[i].bk->create_desc;
      ok = kmst_sink_w_u64(sink, dets[i].syn_id) &&
           kmst_sink_w_u32(sink, dets[i].owner_cid) &&
           kmst_sink_w_u32(sink, (uint32_t)KMST_TEX_FLAG_DETACH) &&
           kmst_sink_write(sink, &td, sizeof(td)) &&
           ckpt_emit_tex_pixels(w, sink, dets[i].bk, &td, out_gpu_fatal);
      cnt++;
    }

    for (int pass = 0; pass < 2 && ok; pass++) {
      for (size_t i = 0; i < w->textures_cap && ok; i++) {
        const vk_texture_t *t = &w->textures[i];
        if (!t->active || t->pending_destroy || !t->backing) continue;
        if (pass == 0 && t->is_view) continue;
        if (pass == 1 && !t->is_view) continue;
        struct kmtl_texture_desc td = t->desc;
        if (t->is_view && find_texture(w, td.parent_handle, t->client_id) == NULL) {
          for (size_t j = 0; j < det_cnt; j++) {
            if (dets[j].bk == t->backing) {
              td.parent_handle = dets[j].syn_id;
              break;
            }
          }
        }
        ok = kmst_sink_w_u64(sink, t->handle) &&
             kmst_sink_w_u32(sink, t->client_id) &&
             kmst_sink_w_u32(sink, 0u) &&
             kmst_sink_write(sink, &td, sizeof(td));
        if (ok) {
          if (t->is_view) {
            ok = kmst_sink_w_u32(sink, 0u);
          } else {
            ok = ckpt_emit_tex_pixels(w, sink, t->backing, &td, out_gpu_fatal);
          }
        }
        cnt++;
      }
    }
    free(dets);
    if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_TEXTURES, cnt, sh_off, sp_off, &sec_count);
  } else {
    ok = false;
  }

  /* KMST_SEC_SAMPLERS */
  if (ok && kmst_sink_sec_begin(sink, KMST_SEC_SAMPLERS, &sh_off, &sp_off)) {
    uint32_t cnt = 0;
    for (size_t i = 0; i < w->samplers_cap && ok; i++) {
      const vk_sampler_t *s = &w->samplers[i];
      if (!s->active || s->pending_destroy) continue;
      ok = kmst_sink_w_u64(sink, s->handle) &&
           kmst_sink_w_u32(sink, s->client_id) &&
           kmst_sink_write(sink, &s->desc, sizeof(s->desc));
      cnt++;
    }
    if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_SAMPLERS, cnt, sh_off, sp_off, &sec_count);
  } else {
    ok = false;
  }

  /* KMST_SEC_DEPTH_STENC */
  if (ok && kmst_sink_sec_begin(sink, KMST_SEC_DEPTH_STENC, &sh_off, &sp_off)) {
    uint32_t cnt = 0;
    for (size_t i = 0; i < w->depth_stencils_cap && ok; i++) {
      const vk_depth_stencil_t *d = &w->depth_stencils[i];
      if (!d->active) continue;
      ok = kmst_sink_w_u64(sink, d->handle) &&
           kmst_sink_w_u32(sink, d->client_id) &&
           kmst_sink_write(sink, &d->desc, sizeof(d->desc));
      cnt++;
    }
    if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_DEPTH_STENC, cnt, sh_off, sp_off, &sec_count);
  } else {
    ok = false;
  }

  /* KMST_SEC_RENDER_PSOS */
  if (ok && kmst_sink_sec_begin(sink, KMST_SEC_RENDER_PSOS, &sh_off, &sp_off)) {
    uint32_t cnt = 0;
    uint8_t zero_h[KMST_SHA256_LEN] = {0};
    for (size_t i = 0; i < w->render_pipelines_cap && ok; i++) {
      const vk_render_pipeline_t *rp = &w->render_pipelines[i];
      if (!rp->active || rp->pending_destroy || !rp->vtx_spec || !rp->desc_payload) continue;
      ok = kmst_sink_w_u64(sink, rp->handle) &&
           kmst_sink_w_u32(sink, rp->client_id) &&
           kmst_sink_write(sink, rp->vtx_spec->sha256, KMST_SHA256_LEN) &&
           kmst_sink_w_u8(sink, rp->frag_spec ? 1u : 0u) &&
           kmst_sink_write(sink, rp->frag_spec ? rp->frag_spec->sha256 : zero_h, KMST_SHA256_LEN) &&
           kmst_sink_w_u64(sink, (uint64_t)rp->desc_len) &&
           kmst_sink_write(sink, rp->desc_payload, rp->desc_len);
      cnt++;
    }
    if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_RENDER_PSOS, cnt, sh_off, sp_off, &sec_count);
  } else {
    ok = false;
  }

  /* KMST_SEC_VK_SLOT_NEXT */
  if (ok && kmst_sink_sec_begin(sink, KMST_SEC_VK_SLOT_NEXT, &sh_off, &sp_off)) {
    ok = kmst_sink_w_u32(sink, slot_id) && kmst_sink_w_u64(sink, w->next_handle);
    if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_VK_SLOT_NEXT, 1u, sh_off, sp_off, &sec_count);
  } else {
    ok = false;
  }

  free(lset.items);
  free(fset.items);

  if (!ok || sink->err || sink->pos < hdr_base + sizeof(hdr)) {
    return false;
  }
  hdr.section_count = sec_count;
  return kmst_sink_patch(sink, hdr_base, &hdr, sizeof(hdr)) && kmst_sink_flush(sink);
}

static bool handle_vmm_checkpoint(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  bool keep_alive = false;
  if (!ckpt_quiesce_worker(w, req, out_cap, &keep_alive)) {
    return keep_alive;
  }

  uint32_t max_legacy = (out_cap > 0 && out_cap < KMTL_MAX_IN_PAYLOAD) ? out_cap : KMTL_MAX_IN_PAYLOAD;
  kmst_buf_t out;
  kmst_buf_init(&out);
  kmst_sink_t sink;
  kmst_sink_init_mem(&sink, &out, (uint64_t)max_legacy);
  bool gpu_fatal = false;

  bool ser_ok = ckpt_serialize_to_sink(w, req, &sink, &gpu_fatal);
  if (gpu_fatal || w->aux_gpu_fault) {
    kmst_buf_free(&out);
    send_err(w->sock_fd, KMTL_ERR_GPU, "GPU transfer failed during checkpoint", out_cap);
    return false;
  }
  if (!ser_ok || out.oom || sink.limit_hit || out.len > max_legacy) {
    kmst_buf_free(&out);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM,
                    sink.limit_hit ? "checkpoint exceeds legacy response buffer" : "failed to serialize worker GPU checkpoint",
                    out_cap);
  }

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.arg0 = (uint64_t)out.len;
  resp.arg1 = w->next_handle;
  bool sent = send_vmm_blob_resp(w->sock_fd, resp, out.data, (uint32_t)out.len, out_cap);
  kmst_buf_free(&out);
  return sent;
}

static bool handle_vmm_checkpoint_fd(worker_t *w,
                                     const struct kmtl_req_hdr *req,
                                     uint32_t out_cap,
                                     int *passed_fd) {
  int fd = (passed_fd) ? *passed_fd : -1;
  if (fd < 0) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "missing checkpoint fd", out_cap);
  }
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    *passed_fd = -1;
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "checkpoint fd must be a regular file", out_cap);
  }

  bool keep_alive = false;
  if (!ckpt_quiesce_worker(w, req, out_cap, &keep_alive)) {
    close(fd);
    *passed_fd = -1;
    return keep_alive;
  }

  if (!ftruncate_retry(fd, 0)) {
    close(fd);
    *passed_fd = -1;
    return send_err(w->sock_fd, KMTL_ERR_IO, "ftruncate(0) on checkpoint fd failed", out_cap);
  }

  kmst_sink_t sink;
  kmst_sink_init_fd(&sink, fd);
  bool gpu_fatal = false;
  bool ok = ckpt_serialize_to_sink(w, req, &sink, &gpu_fatal);
  if (ok && (sink.pos > (uint64_t)INT64_MAX || !ftruncate_retry(fd, (off_t)sink.pos))) {
    ok = false;
  }
  close(fd);
  *passed_fd = -1;

  if (gpu_fatal || w->aux_gpu_fault) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "GPU transfer failed during checkpoint", out_cap);
    return false;
  }
  if (!ok) {
    return send_err(w->sock_fd, KMTL_ERR_IO, "failed streaming worker GPU checkpoint to fd", out_cap);
  }

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.extra_len = 0u;
  resp.arg0 = sink.pos;
  resp.arg1 = w->next_handle;
  return send_resp(w->sock_fd, resp, NULL, 0u, out_cap);
}

/* --- Worker-side KMST v1 Restore --- */

typedef struct {
  uint32_t type;
  uint32_t count;
  const uint8_t *data;
  size_t len;
} rst_sec_t;

typedef struct {
  uint8_t sha256[KMST_SHA256_LEN];
  uint32_t fn_type;
  bool is_binary;
  uint32_t binding_mask;
  uint32_t readonly_mask;
  const uint8_t *spirv;
  size_t spirv_bytes;
} rst_spv_t;

typedef struct {
  uint64_t handle;
  uint32_t client_id;
  uint64_t shm_len;
} rst_bmeta_t;

typedef struct {
  uint64_t syn_id;
  vk_image_backing_t *bk;
  struct kmtl_texture_desc desc;
  bool can_linear_blit;
} rst_det_t;

static bool rst_parse_func_consts(const uint8_t *payload,
                                  size_t payload_len,
                                  char *out_name,
                                  size_t name_cap,
                                  vk_func_const_t **out_consts,
                                  uint32_t *out_num_consts) {
  if (out_consts) *out_consts = NULL;
  if (out_num_consts) *out_num_consts = 0;
  if (!payload || payload_len < sizeof(struct kmtl_function_req)) return false;
  struct kmtl_function_req fr;
  memcpy(&fr, payload, sizeof(fr));
  size_t pos = sizeof(fr);
  if (fr.name_len == 0 || fr.name_len > KMTL_MAX_FN_NAME_LEN || fr.name_len > payload_len - pos ||
      fr.num_constants > 256u) {
    return false;
  }
  if (out_name && name_cap > 0) {
    size_t cp = (fr.name_len < name_cap - 1u) ? (size_t)fr.name_len : (name_cap - 1u);
    memcpy(out_name, payload + pos, cp);
    out_name[cp] = '\0';
  }
  pos = (size_t)align_up(pos + fr.name_len, 8u);
  if (pos > payload_len) return false;
  if (fr.num_constants == 0 || !out_consts || !out_num_consts) return true;

  vk_func_const_t *consts = calloc(fr.num_constants, sizeof(*consts));
  if (!consts) return false;
  for (uint32_t i = 0; i < fr.num_constants; i++) {
    if (pos + sizeof(struct kmtl_func_const) > payload_len) {
      free(consts);
      return false;
    }
    struct kmtl_func_const fc;
    memcpy(&fc, payload + pos, sizeof(fc));
    pos += sizeof(fc);
    uint32_t exp_len = kmtl_func_const_size(fc.data_type);
    uint64_t pad_len = align_up(fc.value_len, 8u);
    if (exp_len == 0 || exp_len > 64u || fc.value_len < exp_len || pad_len > payload_len - pos ||
        fc.index > 65535u) {
      free(consts);
      return false;
    }
    consts[i].index = fc.index;
    consts[i].data_type = fc.data_type;
    consts[i].value_len = exp_len;
    memcpy(consts[i].value, payload + pos, exp_len);
    pos += (size_t)pad_len;
  }
  *out_consts = consts;
  *out_num_consts = fr.num_constants;
  return true;
}

static bool rst_compile_fn_spec_fallback(worker_t *w, vk_fn_spec_t *spec, char *err_buf, size_t err_cap) {
  if (!spec || !spec->lib_blob) return false;
  if (!kido_air2_available()) {
    snprintf(err_buf, err_cap, "libair2 unavailable during checkpoint restore");
    return false;
  }
  air2_target_caps_t caps;
  if (!build_worker_air2_caps(w, &caps)) {
    snprintf(err_buf, err_cap, "air2 caps init failed during checkpoint restore");
    return false;
  }
  if (spec->lib_blob->kind == KMST_LIB_DATA) {
    kido_air2_spirv_t ar = {0};
    if (!compile_metallib_sandboxed(w, spec->lib_blob->payload, spec->lib_blob->payload_len,
                                    spec->name, &caps, &ar, err_buf, err_cap)) {
      return false;
    }
    spec->spirv = ar.words;
    spec->spirv_bytes = ar.bytes;
    spec->binding_mask = ar.binding_mask;
    spec->readonly_mask = ar.readonly_mask;
    spec->is_binary = true;
    spec->fn_type = ar.mtl_fn_type ? ar.mtl_fn_type : KMTL_FN_TYPE_KERNEL;
    return true;
  }
  if (spec->lib_blob->kind != KMST_LIB_SOURCE ||
      spec->lib_blob->payload_len < sizeof(struct kmtl_compile_opts)) {
    snprintf(err_buf, err_cap, "malformed source library blob during restore");
    return false;
  }
  const uint8_t *p = spec->lib_blob->payload;
  size_t plen = spec->lib_blob->payload_len;
  struct kmtl_compile_opts co;
  memcpy(&co, p, sizeof(co));
  size_t pos = sizeof(co);
  if (co.source_len == 0 || co.source_len > plen - pos || co.num_macros > 1024u) return false;
  const char *src = (const char *)(p + pos);
  pos += co.source_len;

  air2_msl_macro_t *macros = NULL;
  if (co.num_macros > 0) {
    macros = calloc(co.num_macros, sizeof(*macros));
    if (!macros) return false;
    for (uint32_t i = 0; i < co.num_macros; i++) {
      if (pos + sizeof(struct kmtl_macro_hdr) > plen) { free(macros); return false; }
      struct kmtl_macro_hdr mh;
      memcpy(&mh, p + pos, sizeof(mh));
      pos += sizeof(mh);
      if (mh.key_len == 0 || mh.key_len > plen - pos) { free(macros); return false; }
      macros[i].key = (const char *)(p + pos);
      macros[i].key_len = mh.key_len;
      pos += mh.key_len;
      if (mh.val_len > plen - pos) { free(macros); return false; }
      macros[i].val = (const char *)(p + pos);
      macros[i].val_len = mh.val_len;
      pos += mh.val_len;
    }
  }
  kido_air2_glsl_t glsl;
  bool gok = kido_air2_compile_msl_glsl(&w->air_sess, src, co.source_len, macros, co.num_macros,
                                        spec->name, w->has_graphics, &caps, &glsl, err_buf, err_cap);
  free(macros);
  if (!gok) return false;

  uint32_t fn_type = glsl.mtl_fn_type ? glsl.mtl_fn_type : KMTL_FN_TYPE_KERNEL;
  uint32_t *spv = NULL;
  size_t spv_bytes = 0;
  bool sok = compile_glsl_to_spirv(w->glslang_path, glsl.glsl, glsl.bytes, fn_type, w->compile_timeout_ms,
                                   &spv, &spv_bytes, err_buf, err_cap);
  spec->binding_mask = glsl.binding_mask;
  spec->readonly_mask = glsl.readonly_mask;
  kido_air2_glsl_free(&glsl);
  if (!sok) return false;
  spec->spirv = spv;
  spec->spirv_bytes = spv_bytes;
  spec->fn_type = fn_type;
  spec->is_binary = false;
  return true;
}

static bool rst_restore_library(worker_t *w, uint64_t handle, uint32_t cid, vk_lib_blob_t *blob) {
  if (!blob) return false;
  size_t idx = w->libraries_cap;
  for (size_t i = 0; i < w->libraries_cap; i++) {
    if (!w->libraries[i].active) { idx = i; break; }
  }
  if (idx == w->libraries_cap) {
    size_t ncap = w->libraries_cap ? w->libraries_cap * 2u : 32u;
    vk_library_t *nl = realloc(w->libraries, ncap * sizeof(*nl));
    if (!nl) return false;
    memset(nl + w->libraries_cap, 0, (ncap - w->libraries_cap) * sizeof(*nl));
    w->libraries = nl;
    w->libraries_cap = ncap;
  }
  vk_library_t *lib = &w->libraries[idx];
  memset(lib, 0, sizeof(*lib));

  if (blob->kind == KMST_LIB_DATA) {
    uint8_t *copy = malloc(blob->payload_len);
    if (!copy) return false;
    memcpy(copy, blob->payload, blob->payload_len);
    lib->active = true;
    lib->handle = handle;
    lib->client_id = cid;
    lib->is_binary = true;
    lib->binary = copy;
    lib->binary_len = blob->payload_len;
    lib->blob = lib_blob_retain(blob);
    w->total_lib_binary_bytes += blob->payload_len;
    return true;
  }

  if (blob->kind != KMST_LIB_SOURCE || blob->payload_len < sizeof(struct kmtl_compile_opts)) {
    return false;
  }
  const uint8_t *p = blob->payload;
  size_t plen = blob->payload_len;
  struct kmtl_compile_opts co;
  memcpy(&co, p, sizeof(co));
  size_t pos = sizeof(co);
  if (co.source_len == 0 || co.source_len > plen - pos || co.num_macros > 1024u) return false;

  char *src = malloc(co.source_len + 1u);
  if (!src) return false;
  memcpy(src, p + pos, co.source_len);
  src[co.source_len] = '\0';
  pos += co.source_len;

  air2_msl_macro_t *macros = NULL;
  char **mkeys = NULL;
  char **mvals = NULL;
  if (co.num_macros > 0) {
    macros = calloc(co.num_macros, sizeof(*macros));
    mkeys = calloc(co.num_macros, sizeof(*mkeys));
    mvals = calloc(co.num_macros, sizeof(*mvals));
    if (!macros || !mkeys || !mvals) goto fail_src;
    for (uint32_t i = 0; i < co.num_macros; i++) {
      if (pos + sizeof(struct kmtl_macro_hdr) > plen) goto fail_src;
      struct kmtl_macro_hdr mh;
      memcpy(&mh, p + pos, sizeof(mh));
      pos += sizeof(mh);
      if (mh.key_len == 0 || mh.key_len > plen - pos) goto fail_src;
      mkeys[i] = malloc(mh.key_len + 1u);
      if (!mkeys[i]) goto fail_src;
      memcpy(mkeys[i], p + pos, mh.key_len);
      mkeys[i][mh.key_len] = '\0';
      pos += mh.key_len;
      if (mh.val_len > plen - pos) goto fail_src;
      mvals[i] = malloc(mh.val_len + 1u);
      if (!mvals[i]) goto fail_src;
      if (mh.val_len > 0) memcpy(mvals[i], p + pos, mh.val_len);
      mvals[i][mh.val_len] = '\0';
      pos += mh.val_len;
      macros[i].key = mkeys[i];
      macros[i].key_len = mh.key_len;
      macros[i].val = mvals[i];
      macros[i].val_len = mh.val_len;
    }
  }

  lib->active = true;
  lib->handle = handle;
  lib->client_id = cid;
  lib->is_binary = false;
  lib->source = src;
  lib->source_len = co.source_len;
  lib->macros = macros;
  lib->macro_keys = mkeys;
  lib->macro_vals = mvals;
  lib->num_macros = co.num_macros;
  lib->blob = lib_blob_retain(blob);
  w->total_lib_source_bytes += co.source_len;
  return true;

fail_src:
  free(src);
  if (mkeys) { for (uint32_t i = 0; i < co.num_macros; i++) free(mkeys[i]); }
  if (mvals) { for (uint32_t i = 0; i < co.num_macros; i++) free(mvals[i]); }
  free(mkeys);
  free(mvals);
  free(macros);
  return false;
}

static bool rst_restore_function(worker_t *w, uint64_t handle, uint32_t cid, vk_fn_spec_t *spec) {
  if (!spec || !spec->spirv || spec->spirv_bytes < 20u) return false;
  vk_func_const_t *consts = NULL;
  uint32_t num_consts = 0;
  char parsed_name[KMTL_MAX_FN_NAME_LEN + 1u] = {0};
  if (spec->payload && spec->payload_len > 0) {
    if (!rst_parse_func_consts(spec->payload, spec->payload_len, parsed_name, sizeof(parsed_name),
                               &consts, &num_consts)) {
      return false;
    }
  }
  uint32_t *spv_copy = malloc(spec->spirv_bytes);
  if (!spv_copy) {
    free(consts);
    return false;
  }
  memcpy(spv_copy, spec->spirv, spec->spirv_bytes);

  kido_spv_info_t spv_info;
  memset(&spv_info, 0, sizeof(spv_info));
  uint32_t fn_type = spec->fn_type ? spec->fn_type : KMTL_FN_TYPE_KERNEL;
  uint32_t bmask = spec->binding_mask;
  uint32_t rmask = spec->readonly_mask;
  if (kido_spirv_reflect(spv_copy, spec->spirv_bytes, &spv_info)) {
    if (spv_info.mtl_fn_type != KMTL_FN_TYPE_UNKNOWN) fn_type = spv_info.mtl_fn_type;
    uint32_t set_idx = (fn_type == KMTL_FN_TYPE_FRAGMENT) ? 1u : 0u;
    if (bmask == 0u) bmask = spv_info.buf_mask[set_idx];
    if (rmask == 0u) rmask = spv_info.buf_readonly_mask[set_idx];
  }

  size_t idx = w->functions_cap;
  for (size_t i = 0; i < w->functions_cap; i++) {
    if (!w->functions[i].active) { idx = i; break; }
  }
  if (idx == w->functions_cap) {
    size_t ncap = w->functions_cap ? w->functions_cap * 2u : 64u;
    vk_function_t *nf = realloc(w->functions, ncap * sizeof(*nf));
    if (!nf) {
      free(spv_copy);
      free(consts);
      return false;
    }
    memset(nf + w->functions_cap, 0, (ncap - w->functions_cap) * sizeof(*nf));
    w->functions = nf;
    w->functions_cap = ncap;
  }

  vk_function_t *fn = &w->functions[idx];
  memset(fn, 0, sizeof(*fn));
  fn->active = true;
  fn->handle = handle;
  fn->client_id = cid;
  fn->fn_type = fn_type;
  snprintf(fn->name, sizeof(fn->name), "%s", spec->name[0] ? spec->name : parsed_name);
  fn->spirv = spv_copy;
  fn->spirv_bytes = spec->spirv_bytes;
  fn->binding_mask = bmask;
  fn->readonly_mask = rmask;
  fn->spv_info = spv_info;
  fn->consts = consts;
  fn->num_consts = num_consts;
  fn->is_binary = spec->is_binary;
  fn->spec = fn_spec_retain(spec);
  w->total_fn_spirv_bytes += spec->spirv_bytes;
  return true;
}

static bool rst_restore_compute_pso(worker_t *w,
                                    uint64_t handle,
                                    uint32_t cid,
                                    vk_fn_spec_t *spec,
                                    uint64_t max_tg_in,
                                    uint64_t pso_flags) {
  if (!spec || !spec->spirv || spec->spirv_bytes < 20u) return false;
  vk_func_const_t *consts = NULL;
  uint32_t num_consts = 0;
  if (spec->payload && spec->payload_len > 0) {
    if (!rst_parse_func_consts(spec->payload, spec->payload_len, NULL, 0, &consts, &num_consts)) {
      return false;
    }
  }
  kido_spv_info_t spv_info;
  memset(&spv_info, 0, sizeof(spv_info));
  uint32_t bmask = spec->binding_mask;
  uint32_t rmask = spec->readonly_mask;
  if (kido_spirv_reflect(spec->spirv, spec->spirv_bytes, &spv_info)) {
    if (bmask == 0u) bmask = spv_info.buf_mask[0];
    if (rmask == 0u) rmask = spv_info.buf_readonly_mask[0];
  }

  uint32_t dev_max_tg = w->props.limits.maxComputeWorkGroupInvocations;
  uint32_t max_tg = (max_tg_in > 0 && max_tg_in <= dev_max_tg) ? (uint32_t)max_tg_in : dev_max_tg;

  VkShaderModuleCreateInfo smci = {
      .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
      .codeSize = spec->spirv_bytes,
      .pCode = spec->spirv,
  };
  VkShaderModule shader = VK_NULL_HANDLE;
  if (vkCreateShaderModule(w->device, &smci, NULL, &shader) != VK_SUCCESS) {
    free(consts);
    return false;
  }

  VkDescriptorSetLayoutBinding bindings[KMTL_VK_MAX_SPV_BINDINGS];
  uint32_t nb = 0;
  for (uint32_t s = 0; s < KMTL_MAX_BUFFER_SLOTS; s++) {
    if (!(bmask & (1u << s))) continue;
    bindings[nb++] = (VkDescriptorSetLayoutBinding){
        .binding = s,
        .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
        .descriptorCount = 1,
        .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
    };
  }
  for (uint32_t i = 0; i < spv_info.num_bindings && nb < KMTL_VK_MAX_SPV_BINDINGS; i++) {
    if (spv_info.bindings[i].set != 0u) continue;
    uint32_t b = spv_info.bindings[i].binding;
    if (b < KMTL_MAX_BUFFER_SLOTS && (bmask & (1u << b))) continue;
    bindings[nb++] = (VkDescriptorSetLayoutBinding){
        .binding = b,
        .descriptorType = spv_info.bindings[i].desc_type,
        .descriptorCount = 1,
        .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
    };
  }
  VkDescriptorSetLayoutCreateInfo dslci = {
      .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
      .bindingCount = nb,
      .pBindings = nb ? bindings : NULL,
  };
  VkDescriptorSetLayout dsl = VK_NULL_HANDLE;
  if (vkCreateDescriptorSetLayout(w->device, &dslci, NULL, &dsl) != VK_SUCCESS) {
    vkDestroyShaderModule(w->device, shader, NULL);
    free(consts);
    return false;
  }

  VkPushConstantRange pcr = {
      .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
      .offset = 0,
      .size = 128,
  };
  VkPipelineLayoutCreateInfo plci = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
      .setLayoutCount = 1,
      .pSetLayouts = &dsl,
      .pushConstantRangeCount = 1,
      .pPushConstantRanges = &pcr,
  };
  VkPipelineLayout pl = VK_NULL_HANDLE;
  if (vkCreatePipelineLayout(w->device, &plci, NULL, &pl) != VK_SUCCESS) {
    vkDestroyDescriptorSetLayout(w->device, dsl, NULL);
    vkDestroyShaderModule(w->device, shader, NULL);
    free(consts);
    return false;
  }

  size_t idx = w->pipelines_cap;
  for (size_t i = 0; i < w->pipelines_cap; i++) {
    if (!w->pipelines[i].active) { idx = i; break; }
  }
  if (idx == w->pipelines_cap) {
    size_t ncap = w->pipelines_cap ? w->pipelines_cap * 2u : 64u;
    vk_pipeline_t *np = realloc(w->pipelines, ncap * sizeof(*np));
    if (!np) {
      vkDestroyPipelineLayout(w->device, pl, NULL);
      vkDestroyDescriptorSetLayout(w->device, dsl, NULL);
      vkDestroyShaderModule(w->device, shader, NULL);
      free(consts);
      return false;
    }
    memset(np + w->pipelines_cap, 0, (ncap - w->pipelines_cap) * sizeof(*np));
    w->pipelines = np;
    w->pipelines_cap = ncap;
  }

  vk_pipeline_t *p = &w->pipelines[idx];
  memset(p, 0, sizeof(*p));
  p->active = true;
  p->handle = handle;
  p->client_id = cid;
  p->shader = shader;
  p->ds_layout = dsl;
  p->pipe_layout = pl;
  p->binding_mask = bmask;
  p->readonly_mask = rmask;
  p->spv_info = spv_info;
  p->max_tg = max_tg;
  p->pso_flags = pso_flags;
  p->is_binary = spec->is_binary;
  p->consts = consts;
  p->num_consts = num_consts;
  p->fn_spec = fn_spec_retain(spec);
  return true;
}

static bool rst_restore_buffer(worker_t *w,
                               uint64_t handle,
                               uint32_t cid,
                               uint64_t resource_options,
                               uint64_t shm_off,
                               uint64_t aligned_len,
                               uint64_t requested_len,
                               uint64_t shm_len) {
  if (aligned_len == 0 || shm_len < aligned_len || shm_off > w->shm_size ||
      shm_len > w->shm_size - shm_off) {
    return false;
  }
  if (!kmtl_shm_reserve(&w->shm_alloc, shm_off, shm_len)) return false;

  VkBuffer buf = VK_NULL_HANDLE;
  VkDeviceMemory mem = VK_NULL_HANDLE;
  void *mapped = NULL;
  int dmabuf_fd = -1;
  bool is_dmabuf = false;
  bool is_host_ptr = false;

  if (w->buf_tier == KMTL_BUF_TIER_DMABUF) {
    is_dmabuf = try_alloc_dmabuf_vk_buffer(w, shm_off, aligned_len, shm_len, &buf, &mem,
                                           &dmabuf_fd, NULL);
  } else if (w->buf_tier == KMTL_BUF_TIER_HOST_PTR) {
    is_host_ptr = try_alloc_host_ptr_vk_buffer(w, shm_off, aligned_len, shm_len, &buf, &mem);
  }
  if (!is_dmabuf && !is_host_ptr) {
    if (!alloc_host_visible_vk_buffer(w, aligned_len, &buf, &mem, &mapped)) {
      kmtl_shm_free(&w->shm_alloc, shm_off, shm_len);
      return false;
    }
    if (mapped && w->shm_base) {
      memcpy(mapped, w->shm_base + shm_off, (size_t)aligned_len);
    }
  }
#if defined(__aarch64__)
  else if (!w->dma_coherent && w->shm_base) {
    /* Host copied BAR4 pages into memfd outside KVM Stage-2 dirty tracking: clean+invalidate to PoC! */
    arm64_flush_poc_parallel(w, w->shm_base + shm_off, (size_t)shm_len, true);
  }
#endif

  size_t idx = w->buffers_cap;
  for (size_t i = 0; i < w->buffers_cap; i++) {
    if (!w->buffers[i].active) { idx = i; break; }
  }
  if (idx == w->buffers_cap) {
    size_t ncap = w->buffers_cap ? w->buffers_cap * 2u : 64u;
    vk_buffer_t *nb = realloc(w->buffers, ncap * sizeof(*nb));
    if (!nb) {
      if (mapped) vkUnmapMemory(w->device, mem);
      vkDestroyBuffer(w->device, buf, NULL);
      vkFreeMemory(w->device, mem, NULL);
      if (dmabuf_fd >= 0) close(dmabuf_fd);
      kmtl_shm_free(&w->shm_alloc, shm_off, shm_len);
      return false;
    }
    memset(nb + w->buffers_cap, 0, (ncap - w->buffers_cap) * sizeof(*nb));
    for (size_t k = w->buffers_cap; k < ncap; k++) nb[k].dmabuf_fd = -1;
    w->buffers = nb;
    w->buffers_cap = ncap;
  }

  vk_buffer_t *slot = &w->buffers[idx];
  memset(slot, 0, sizeof(*slot));
  slot->active = true;
  slot->handle = handle;
  slot->client_id = cid;
  slot->resource_options = resource_options;
  slot->shm_offset = shm_off;
  slot->shm_len = shm_len;
  slot->aligned_len = aligned_len;
  slot->requested_len = requested_len;
  slot->is_dmabuf = is_dmabuf;
  slot->is_host_ptr = is_host_ptr;
  slot->dmabuf_fd = dmabuf_fd;
  slot->buffer = buf;
  slot->memory = mem;
  slot->mapped = mapped;
  w->used_bytes += shm_len;
  return true;
}

static bool rst_create_image_backing(worker_t *w,
                                     const struct kmtl_texture_desc *td,
                                     vk_image_backing_t **out_bk,
                                     kido_vk_pixfmt_t *out_pf,
                                     VkImageViewType *out_vt,
                                     bool *out_can_linear) {
  kido_vk_pixfmt_t pf;
  VkImageType img_type = VK_IMAGE_TYPE_2D;
  VkImageViewType view_type = VK_IMAGE_VIEW_TYPE_2D;
  if (!kido_vk_map_pixel_format(td->pixel_format, w->fallback_d32s8, &pf) ||
      !kido_vk_map_texture_type(td->texture_type, &img_type, &view_type)) {
    return false;
  }
  if (td->width == 0 || td->width > 16384u ||
      td->height == 0 || td->height > 16384u ||
      td->depth == 0 || td->depth > 2048u ||
      td->array_length == 0 || td->array_length > 2048u ||
      td->mipmap_level_count == 0 || td->mipmap_level_count > 16u ||
      td->sample_count == 0 || td->sample_count > 16u ||
      td->storage_mode > KMTL_STORAGE_MODE_MEMORYLESS) {
    return false;
  }
  VkSampleCountFlagBits vk_samples = VK_SAMPLE_COUNT_1_BIT;
  if (!kido_vk_map_sample_count(td->sample_count, &vk_samples)) return false;
  if (td->sample_count > 1u) {
    VkSampleCountFlags allowed = (pf.is_depth || pf.is_stencil)
                                     ? w->props.limits.framebufferDepthSampleCounts
                                     : w->props.limits.framebufferColorSampleCounts;
    if ((allowed & vk_samples) == 0 || td->mipmap_level_count != 1u) return false;
  }
  if (td->texture_type == 6u && !w->has_image_cube_array) return false;

  uint32_t width = td->width;
  uint32_t height = (td->texture_type == 0u || td->texture_type == 1u) ? 1u : td->height;
  uint32_t depth = (td->texture_type == 7u) ? td->depth : 1u;
  uint32_t mip_levels = td->mipmap_level_count;
  uint32_t sample_count = td->sample_count;
  uint32_t total_slices = (td->texture_type == 5u || td->texture_type == 6u)
                              ? (td->array_length * 6u)
                              : td->array_length;
  if (td->texture_type == 7u) total_slices = 1u;
  if (total_slices == 0) total_slices = 1u;
  uint32_t usage = td->usage;
  if (usage == 0u) usage = (td->storage_mode == KMTL_STORAGE_MODE_MEMORYLESS) ? 0x4u : 0x1u;

  VkFormatProperties fp;
  vkGetPhysicalDeviceFormatProperties(w->phys_dev, pf.vk_format, &fp);
  VkFormatFeatureFlags feats = fp.optimalTilingFeatures;
  if (feats == 0) return false;

  VkImageUsageFlags vk_usage = 0;
  if (feats & VK_FORMAT_FEATURE_TRANSFER_SRC_BIT) vk_usage |= VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
  if (feats & VK_FORMAT_FEATURE_TRANSFER_DST_BIT) vk_usage |= VK_IMAGE_USAGE_TRANSFER_DST_BIT;
  if (feats & VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT) vk_usage |= VK_IMAGE_USAGE_SAMPLED_BIT;
  if (pf.is_depth || pf.is_stencil) {
    if (feats & VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT) {
      vk_usage |= VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT;
    }
  } else if (!pf.is_compressed) {
    if ((feats & VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT) && (usage == 0u || (usage & 0x4u))) {
      vk_usage |= VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT;
    }
  }
  if ((usage & 0x2u) && sample_count == 1u && (feats & VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT)) {
    vk_usage |= VK_IMAGE_USAGE_STORAGE_BIT;
  }
  if (vk_usage == 0) return false;

  VkImageCreateFlags cflags = 0;
  if (td->texture_type == 5u || td->texture_type == 6u) cflags |= VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT;
  if (td->texture_type == 7u) cflags |= VK_IMAGE_CREATE_2D_ARRAY_COMPATIBLE_BIT;
  if (usage & 0x10u) cflags |= VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT;

  VkImageCreateInfo ici = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
      .flags = cflags,
      .imageType = img_type,
      .format = pf.vk_format,
      .extent = {width, height, depth},
      .mipLevels = mip_levels,
      .arrayLayers = total_slices,
      .samples = vk_samples,
      .tiling = VK_IMAGE_TILING_OPTIMAL,
      .usage = vk_usage,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
      .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
  };
  VkImage img = VK_NULL_HANDLE;
  if (vkCreateImage(w->device, &ici, NULL, &img) != VK_SUCCESS) return false;
  VkMemoryRequirements mr;
  vkGetImageMemoryRequirements(w->device, img, &mr);
  int mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
  if (mtype < 0) mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits, 0);
  if (mtype < 0) {
    vkDestroyImage(w->device, img, NULL);
    return false;
  }
  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .allocationSize = mr.size,
      .memoryTypeIndex = (uint32_t)mtype,
  };
  VkDeviceMemory mem = VK_NULL_HANDLE;
  if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS) {
    vkDestroyImage(w->device, img, NULL);
    return false;
  }
  if (vkBindImageMemory(w->device, img, mem, 0) != VK_SUCCESS) {
    vkFreeMemory(w->device, mem, NULL);
    vkDestroyImage(w->device, img, NULL);
    return false;
  }
  vk_image_backing_t *bk = calloc(1, sizeof(*bk));
  if (!bk) {
    vkFreeMemory(w->device, mem, NULL);
    vkDestroyImage(w->device, img, NULL);
    return false;
  }
  bk->ref_count = 1u;
  bk->image = img;
  bk->memory = mem;
  bk->vk_format = pf.vk_format;
  bk->aspect_mask = pf.aspect_mask;
  bk->width = width;
  bk->height = height;
  bk->depth = depth;
  bk->mip_levels = mip_levels;
  bk->array_layers = total_slices;
  bk->sample_count = sample_count;
  bk->allocated_bytes = mr.size;
  bk->create_desc = *td;
  for (uint32_t m = 0; m < 16u; m++) bk->mip_layouts[m] = VK_IMAGE_LAYOUT_UNDEFINED;

  *out_bk = bk;
  if (out_pf) *out_pf = pf;
  if (out_vt) *out_vt = view_type;
  if (out_can_linear) {
    *out_can_linear = (feats & VK_FORMAT_FEATURE_BLIT_SRC_BIT) &&
                      (feats & VK_FORMAT_FEATURE_BLIT_DST_BIT) &&
                      (feats & VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT);
  }
  return true;
}

static bool rst_upload_tex_subimgs(worker_t *w,
                                   kmst_rd_t *r,
                                   vk_image_backing_t *bk,
                                   const struct kmtl_texture_desc *td,
                                   bool apply,
                                   bool *out_gpu_fatal) {
  uint32_t nsub = 0;
  if (!kmst_r_u32(r, &nsub)) return false;
  if (nsub > KMST_MAX_TEX_SUBIMGS) return false;
  kido_vk_pixfmt_t pf;
  memset(&pf, 0, sizeof(pf));
  if (apply && bk && td) {
    if (!kido_vk_map_pixel_format(td->pixel_format, w->fallback_d32s8, &pf)) return false;
  }
  for (uint32_t k = 0; k < nsub; k++) {
    uint32_t s = 0, m = 0, asp = 0, sw = 0, sh = 0, sd = 0;
    uint64_t bpr = 0, bpi = 0, dlen = 0;
    uint8_t dkind = 0;
    if (!kmst_r_u32(r, &s) || !kmst_r_u32(r, &m) || !kmst_r_u32(r, &asp) ||
        !kmst_r_u32(r, &sw) || !kmst_r_u32(r, &sh) || !kmst_r_u32(r, &sd) ||
        !kmst_r_u64(r, &bpr) || !kmst_r_u64(r, &bpi) ||
        !kmst_r_u8(r, &dkind) || !kmst_r_u64(r, &dlen)) {
      return false;
    }
    if (dkind > (uint8_t)KMST_DATA_RAW) return false;
    const uint8_t *raw = NULL;
    if (dlen > 0) {
      if (dlen > (uint64_t)SIZE_MAX || !kmst_r_slice(r, (size_t)dlen, &raw)) return false;
    }
    if (!apply || !bk || !td) continue;
    if (m >= bk->mip_levels || m >= 16u) return false;
    if (td->texture_type == 7u ? (s != 0u) : (s >= bk->array_layers)) return false;
    uint32_t aidx = (pf.is_depth && pf.is_stencil && asp == 2u) ? 1u : 0u;
    ckpt_subimg_t si;
    if (!ckpt_compute_subimg(td->texture_type, bk->width, bk->height, bk->depth, &pf, m, aidx, &si)) {
      return false;
    }
    if (asp != si.aspect_code || sw != si.w || sh != si.h || sd != si.d) return false;
    if (dkind == KMST_DATA_NONE) continue;
    if (dkind == KMST_DATA_RAW) {
      if (!raw || dlen != si.total_bytes) return false;
      if (!ckpt_upload_subimg_chunked(w, bk, td->texture_type, s, m, &si, raw, out_gpu_fatal)) {
        return false;
      }
    } else if (dkind == KMST_DATA_ZERO) {
      if (dlen != 0ULL) return false;
      if (!ckpt_upload_subimg_chunked(w, bk, td->texture_type, s, m, &si, NULL, out_gpu_fatal)) {
        return false;
      }
    }
  }
  return true;
}

static bool rst_restore_sampler(worker_t *w, uint64_t handle, uint32_t cid,
                                const struct kmtl_sampler_desc *sd) {
  VkSamplerAddressMode am_u, am_v, am_w;
  VkBorderColor border;
  VkCompareOp cmp_op;
  if (sd->min_filter > 1u || sd->mag_filter > 1u || sd->mip_filter > 2u ||
      sd->max_anisotropy == 0 || sd->max_anisotropy > 16u ||
      !kido_vk_map_address_mode(sd->s_address_mode, w->has_mirror_clamp, &am_u) ||
      !kido_vk_map_address_mode(sd->t_address_mode, w->has_mirror_clamp, &am_v) ||
      !kido_vk_map_address_mode(sd->r_address_mode, w->has_mirror_clamp, &am_w) ||
      !kido_vk_map_border_color(sd->border_color, &border) ||
      !kido_vk_map_compare_op(sd->compare_function, &cmp_op)) {
    return false;
  }
  if (sd->s_address_mode == 4u || sd->t_address_mode == 4u || sd->r_address_mode == 4u) {
    border = VK_BORDER_COLOR_FLOAT_TRANSPARENT_BLACK;
  }
  bool unnorm = (sd->normalized_coordinates == 0u);
  VkFilter min_f = (sd->min_filter == 1u) ? VK_FILTER_LINEAR : VK_FILTER_NEAREST;
  VkFilter mag_f = (sd->mag_filter == 1u) ? VK_FILTER_LINEAR : VK_FILTER_NEAREST;
  VkSamplerMipmapMode mip_m =
      (sd->mip_filter == 2u) ? VK_SAMPLER_MIPMAP_MODE_LINEAR : VK_SAMPLER_MIPMAP_MODE_NEAREST;
  float min_lod = isnan(sd->lod_min_clamp) ? 0.0f : sd->lod_min_clamp;
  float max_lod = (sd->mip_filter == 0u) ? 0.0f : (isnan(sd->lod_max_clamp) ? VK_LOD_CLAMP_NONE : sd->lod_max_clamp);
  if (sd->mip_filter == 0u) min_lod = 0.0f;
  if (max_lod < min_lod) max_lod = min_lod;
  bool aniso = !unnorm && w->has_anisotropy && sd->max_anisotropy > 1u;
  float max_aniso = (float)sd->max_anisotropy;
  if (max_aniso > w->props.limits.maxSamplerAnisotropy) max_aniso = w->props.limits.maxSamplerAnisotropy;
  bool cmp_en = !unnorm && (sd->compare_function != 0u);
  if (unnorm) {
    mag_f = min_f;
    mip_m = VK_SAMPLER_MIPMAP_MODE_NEAREST;
    min_lod = 0.0f;
    max_lod = 0.0f;
    if (am_u != VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE && am_u != VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_BORDER)
      am_u = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
    if (am_v != VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE && am_v != VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_BORDER)
      am_v = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
  }
  VkSamplerCreateInfo sci = {
      .sType = VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO,
      .magFilter = mag_f,
      .minFilter = min_f,
      .mipmapMode = mip_m,
      .addressModeU = am_u,
      .addressModeV = am_v,
      .addressModeW = am_w,
      .anisotropyEnable = aniso ? VK_TRUE : VK_FALSE,
      .maxAnisotropy = aniso ? max_aniso : 1.0f,
      .compareEnable = cmp_en ? VK_TRUE : VK_FALSE,
      .compareOp = cmp_en ? cmp_op : VK_COMPARE_OP_NEVER,
      .minLod = min_lod,
      .maxLod = max_lod,
      .borderColor = border,
      .unnormalizedCoordinates = unnorm ? VK_TRUE : VK_FALSE,
  };
  VkSampler samp = VK_NULL_HANDLE;
  if (vkCreateSampler(w->device, &sci, NULL, &samp) != VK_SUCCESS) return false;

  size_t idx = w->samplers_cap;
  for (size_t i = 0; i < w->samplers_cap; i++) {
    if (!w->samplers[i].active) { idx = i; break; }
  }
  if (idx == w->samplers_cap) {
    size_t ncap = w->samplers_cap ? w->samplers_cap * 2u : 32u;
    vk_sampler_t *ns = realloc(w->samplers, ncap * sizeof(*ns));
    if (!ns) { vkDestroySampler(w->device, samp, NULL); return false; }
    memset(ns + w->samplers_cap, 0, (ncap - w->samplers_cap) * sizeof(*ns));
    w->samplers = ns;
    w->samplers_cap = ncap;
  }
  vk_sampler_t *s = &w->samplers[idx];
  memset(s, 0, sizeof(*s));
  s->active = true;
  s->handle = handle;
  s->client_id = cid;
  s->sampler = samp;
  s->desc = *sd;
  return true;
}

static bool rst_restore_depth_stencil(worker_t *w, uint64_t handle, uint32_t cid,
                                      const struct kmtl_depth_stencil_desc *dsd) {
  VkCompareOp dcmp;
  if (!kido_vk_map_compare_op(dsd->depth_compare_function, &dcmp)) return false;
  VkStencilOpState front = {
      .failOp = VK_STENCIL_OP_KEEP,
      .passOp = VK_STENCIL_OP_KEEP,
      .depthFailOp = VK_STENCIL_OP_KEEP,
      .compareOp = VK_COMPARE_OP_ALWAYS,
      .compareMask = 0xFFFFFFFFu,
      .writeMask = 0xFFFFFFFFu,
  };
  VkStencilOpState back = front;
  if (dsd->has_front_stencil && !map_stencil_desc(&dsd->front_stencil, &front)) return false;
  if (dsd->has_back_stencil && !map_stencil_desc(&dsd->back_stencil, &back)) return false;

  size_t idx = w->depth_stencils_cap;
  for (size_t i = 0; i < w->depth_stencils_cap; i++) {
    if (!w->depth_stencils[i].active) { idx = i; break; }
  }
  if (idx == w->depth_stencils_cap) {
    size_t ncap = w->depth_stencils_cap ? w->depth_stencils_cap * 2u : 32u;
    vk_depth_stencil_t *nd = realloc(w->depth_stencils, ncap * sizeof(*nd));
    if (!nd) return false;
    memset(nd + w->depth_stencils_cap, 0, (ncap - w->depth_stencils_cap) * sizeof(*nd));
    w->depth_stencils = nd;
    w->depth_stencils_cap = ncap;
  }
  vk_depth_stencil_t *d = &w->depth_stencils[idx];
  memset(d, 0, sizeof(*d));
  d->active = true;
  d->handle = handle;
  d->client_id = cid;
  d->depth_compare = dcmp;
  d->depth_write = (dsd->depth_write_enabled != 0u);
  d->depth_test = d->depth_write || (dcmp != VK_COMPARE_OP_ALWAYS);
  d->stencil_test = (dsd->has_front_stencil != 0u) || (dsd->has_back_stencil != 0u);
  d->front = front;
  d->back = back;
  d->desc = *dsd;
  return true;
}

static bool rst_restore_render_pso(worker_t *w,
                                   uint64_t handle,
                                   uint32_t cid,
                                   vk_fn_spec_t *vtx_spec,
                                   vk_fn_spec_t *frag_spec,
                                   const uint8_t *in_payload,
                                   size_t in_len) {
  if (!vtx_spec || !vtx_spec->spirv || vtx_spec->spirv_bytes < 20u ||
      !in_payload || in_len < sizeof(struct kmtl_render_pipeline_desc) || in_len > 65536u) {
    return false;
  }
  if (frag_spec && (!frag_spec->spirv || frag_spec->spirv_bytes < 20u)) return false;

  struct kmtl_render_pipeline_desc rpd;
  memcpy(&rpd, in_payload, sizeof(rpd));
  if (rpd.num_vertex_attrs > KMTL_MAX_VERTEX_ATTRS ||
      rpd.num_vertex_layouts > KMTL_MAX_VERTEX_LAYOUTS ||
      rpd.label_len > 1024u || rpd.input_primitive_topology > 3u) {
    return false;
  }
  size_t need = sizeof(rpd) +
                (size_t)rpd.num_vertex_attrs * sizeof(struct kmtl_vertex_attr_desc) +
                (size_t)rpd.num_vertex_layouts * sizeof(struct kmtl_vertex_layout_desc) +
                (size_t)rpd.label_len;
  if (need > in_len) return false;

  uint32_t samples = rpd.raster_sample_count ? rpd.raster_sample_count : 1u;
  VkSampleCountFlagBits vk_samples = VK_SAMPLE_COUNT_1_BIT;
  if (!kido_vk_map_sample_count(samples, &vk_samples)) return false;

  vk_render_pipeline_t tmp;
  memset(&tmp, 0, sizeof(tmp));
  tmp.sample_count = samples;
  tmp.alpha_to_coverage = (rpd.flags & KMTL_RPSO_FLAG_ALPHA_TO_COVERAGE) != 0;
  tmp.alpha_to_one = (rpd.flags & KMTL_RPSO_FLAG_ALPHA_TO_ONE) != 0;
  tmp.raster_enabled = (rpd.flags & KMTL_RPSO_FLAG_RASTER_ENABLED) != 0;
  tmp.default_topo_class = (rpd.input_primitive_topology == 1u)   ? 0u
                           : (rpd.input_primitive_topology == 2u) ? 1u
                                                                  : 2u;
  uint32_t color_count = 0;
  for (uint32_t i = 0; i < KMTL_MAX_COLOR_ATTACHMENTS; i++) {
    const struct kmtl_render_color_attach_desc *ca = &rpd.color_attachments[i];
    tmp.color_formats[i] = VK_FORMAT_UNDEFINED;
    tmp.color_blends[i] = (VkPipelineColorBlendAttachmentState){
        .blendEnable = VK_FALSE,
        .colorWriteMask = VK_COLOR_COMPONENT_R_BIT | VK_COLOR_COMPONENT_G_BIT |
                          VK_COLOR_COMPONENT_B_BIT | VK_COLOR_COMPONENT_A_BIT,
    };
    if (ca->pixel_format == 0 && !ca->blending_enabled && ca->write_mask == 0) continue;
    if (ca->pixel_format != 0) {
      kido_vk_pixfmt_t pf;
      if (!kido_vk_map_pixel_format(ca->pixel_format, w->fallback_d32s8, &pf) || pf.is_depth || pf.is_stencil) {
        return false;
      }
      tmp.color_formats[i] = pf.vk_format;
      color_count = i + 1u;
    }
    VkBlendOp rgb_op, alpha_op;
    VkBlendFactor src_rgb, dst_rgb, src_a, dst_a;
    if (!kido_vk_map_blend_op(ca->rgb_blend_op, &rgb_op) ||
        !kido_vk_map_blend_op(ca->alpha_blend_op, &alpha_op) ||
        !kido_vk_map_blend_factor(ca->src_rgb_blend, &src_rgb) ||
        !kido_vk_map_blend_factor(ca->dst_rgb_blend, &dst_rgb) ||
        !kido_vk_map_blend_factor(ca->src_alpha_blend, &src_a) ||
        !kido_vk_map_blend_factor(ca->dst_alpha_blend, &dst_a)) {
      return false;
    }
    tmp.color_blends[i] = (VkPipelineColorBlendAttachmentState){
        .blendEnable = (ca->blending_enabled != 0) ? VK_TRUE : VK_FALSE,
        .srcColorBlendFactor = src_rgb,
        .dstColorBlendFactor = dst_rgb,
        .colorBlendOp = rgb_op,
        .srcAlphaBlendFactor = src_a,
        .dstAlphaBlendFactor = dst_a,
        .alphaBlendOp = alpha_op,
        .colorWriteMask = kido_vk_map_color_write_mask(ca->write_mask),
    };
  }
  tmp.color_count = color_count;
  tmp.depth_format = VK_FORMAT_UNDEFINED;
  tmp.stencil_format = VK_FORMAT_UNDEFINED;
  if (rpd.depth_pixel_format != 0) {
    kido_vk_pixfmt_t dpf;
    if (!kido_vk_map_pixel_format(rpd.depth_pixel_format, w->fallback_d32s8, &dpf) || !dpf.is_depth) return false;
    tmp.depth_format = dpf.vk_format;
  }
  if (rpd.stencil_pixel_format != 0) {
    kido_vk_pixfmt_t spf;
    if (!kido_vk_map_pixel_format(rpd.stencil_pixel_format, w->fallback_d32s8, &spf) || !spf.is_stencil) return false;
    tmp.stencil_format = spf.vk_format;
  }

  size_t pos = sizeof(rpd);
  tmp.num_vtx_attrs = rpd.num_vertex_attrs;
  for (uint32_t i = 0; i < rpd.num_vertex_attrs; i++) {
    memcpy(&tmp.vtx_attrs[i], in_payload + pos, sizeof(struct kmtl_vertex_attr_desc));
    pos += sizeof(struct kmtl_vertex_attr_desc);
  }
  tmp.num_vtx_layouts = rpd.num_vertex_layouts;
  for (uint32_t i = 0; i < rpd.num_vertex_layouts; i++) {
    memcpy(&tmp.vtx_layouts[i], in_payload + pos, sizeof(struct kmtl_vertex_layout_desc));
    pos += sizeof(struct kmtl_vertex_layout_desc);
    if (tmp.vtx_layouts[i].layout_index < KMTL_MAX_VERTEX_LAYOUTS) {
      tmp.vtx_input_buf_mask |= (1u << tmp.vtx_layouts[i].layout_index);
    }
  }

  kido_spv_info_t vspv, fspv;
  memset(&vspv, 0, sizeof(vspv));
  memset(&fspv, 0, sizeof(fspv));
  (void)kido_spirv_reflect(vtx_spec->spirv, vtx_spec->spirv_bytes, &vspv);
  if (frag_spec) (void)kido_spirv_reflect(frag_spec->spirv, frag_spec->spirv_bytes, &fspv);

  VkShaderModuleCreateInfo vsmci = {
      .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
      .codeSize = vtx_spec->spirv_bytes,
      .pCode = vtx_spec->spirv,
  };
  if (vkCreateShaderModule(w->device, &vsmci, NULL, &tmp.vtx_shader) != VK_SUCCESS) return false;
  snprintf(tmp.vtx_entry, sizeof(tmp.vtx_entry), "%s", vspv.entry_name[0] ? vspv.entry_name : "main");
  tmp.vtx_spv = vspv;
  tmp.vtx_is_binary = vtx_spec->is_binary;

  if (frag_spec) {
    VkShaderModuleCreateInfo fsmci = {
        .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
        .codeSize = frag_spec->spirv_bytes,
        .pCode = frag_spec->spirv,
    };
    if (vkCreateShaderModule(w->device, &fsmci, NULL, &tmp.frag_shader) != VK_SUCCESS) {
      vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
      return false;
    }
    tmp.has_frag = true;
    snprintf(tmp.frag_entry, sizeof(tmp.frag_entry), "%s", fspv.entry_name[0] ? fspv.entry_name : "main");
    tmp.frag_spv = fspv;
    tmp.frag_is_binary = frag_spec->is_binary;
  }

  if (!create_stage_dsl(w, &tmp.vtx_spv, 0u, VK_SHADER_STAGE_VERTEX_BIT, &tmp.ds_layouts[0]) ||
      !create_stage_dsl(w, tmp.has_frag ? &tmp.frag_spv : NULL, 1u, VK_SHADER_STAGE_FRAGMENT_BIT,
                        &tmp.ds_layouts[1])) {
    goto fail_rpso;
  }

  tmp.has_push_constants = tmp.vtx_spv.has_push_constants || (tmp.has_frag && tmp.frag_spv.has_push_constants);
  VkPushConstantRange pcr = {
      .stageFlags = VK_SHADER_STAGE_VERTEX_BIT | VK_SHADER_STAGE_FRAGMENT_BIT,
      .offset = 0,
      .size = 128,
  };
  VkPipelineLayoutCreateInfo plci = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
      .setLayoutCount = 2,
      .pSetLayouts = tmp.ds_layouts,
      .pushConstantRangeCount = tmp.has_push_constants ? 1u : 0u,
      .pPushConstantRanges = tmp.has_push_constants ? &pcr : NULL,
  };
  if (vkCreatePipelineLayout(w->device, &plci, NULL, &tmp.pipe_layout) != VK_SUCCESS) goto fail_rpso;

  if (vtx_spec->payload && vtx_spec->payload_len > 0) {
    if (!rst_parse_func_consts(vtx_spec->payload, vtx_spec->payload_len, NULL, 0, &tmp.vtx_consts,
                               &tmp.vtx_num_consts)) {
      goto fail_rpso;
    }
  }
  if (frag_spec && frag_spec->payload && frag_spec->payload_len > 0) {
    if (!rst_parse_func_consts(frag_spec->payload, frag_spec->payload_len, NULL, 0, &tmp.frag_consts,
                               &tmp.frag_num_consts)) {
      goto fail_rpso;
    }
  }

  VkPipeline init_pipe = create_vk_render_pipeline_variant(w, &tmp, tmp.default_topo_class, 0u, 0u);
  if (init_pipe == VK_NULL_HANDLE) goto fail_rpso;
  if (!rpso_push_variant(&tmp, tmp.default_topo_class, 0u, 0u, init_pipe)) {
    vkDestroyPipeline(w->device, init_pipe, NULL);
    goto fail_rpso;
  }

  size_t idx = w->render_pipelines_cap;
  for (size_t i = 0; i < w->render_pipelines_cap; i++) {
    if (!w->render_pipelines[i].active) { idx = i; break; }
  }
  if (idx == w->render_pipelines_cap) {
    size_t ncap = w->render_pipelines_cap ? w->render_pipelines_cap * 2u : 32u;
    vk_render_pipeline_t *nrp = realloc(w->render_pipelines, ncap * sizeof(*nrp));
    if (!nrp) {
      goto fail_rpso;
    }
    memset(nrp + w->render_pipelines_cap, 0, (ncap - w->render_pipelines_cap) * sizeof(*nrp));
    w->render_pipelines = nrp;
    w->render_pipelines_cap = ncap;
  }

  tmp.active = true;
  tmp.handle = handle;
  tmp.client_id = cid;
  tmp.vtx_spec = fn_spec_retain(vtx_spec);
  tmp.frag_spec = frag_spec ? fn_spec_retain(frag_spec) : NULL;
  tmp.desc_payload = malloc(in_len);
  if (tmp.desc_payload) {
    memcpy(tmp.desc_payload, in_payload, in_len);
    tmp.desc_len = in_len;
  }
  w->render_pipelines[idx] = tmp;
  return true;

fail_rpso:
  for (size_t vi = 0; vi < tmp.num_variants; vi++) {
    if (tmp.variants[vi].pipeline) vkDestroyPipeline(w->device, tmp.variants[vi].pipeline, NULL);
  }
  free(tmp.variants);
  free(tmp.vtx_consts);
  free(tmp.frag_consts);
  if (tmp.pipe_layout) vkDestroyPipelineLayout(w->device, tmp.pipe_layout, NULL);
  if (tmp.ds_layouts[0]) vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[0], NULL);
  if (tmp.ds_layouts[1]) vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[1], NULL);
  if (tmp.frag_shader) vkDestroyShaderModule(w->device, tmp.frag_shader, NULL);
  if (tmp.vtx_shader) vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
  return false;
}

static bool handle_vmm_restore_buf(worker_t *w,
                                   const struct kmtl_req_hdr *req,
                                   const uint8_t *in_payload,
                                   size_t in_len,
                                   uint32_t out_cap) {
  if (!in_payload || in_len < sizeof(kmst_header_t)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "truncated KMST checkpoint payload", out_cap);
  }
  kmst_header_t hdr;
  memcpy(&hdr, in_payload, sizeof(hdr));
  if (hdr.magic != KMST_MAGIC || hdr.version != KMST_VERSION ||
      hdr.section_count > KMST_MAX_SECTIONS) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid KMST checkpoint header", out_cap);
  }

  uint32_t target_slot = (uint32_t)req->arg0;
  bool filter_slot = (req->arg0 != UINT64_MAX);

  /* Index all TLV sections and validate framing up front. */
  rst_sec_t secs[KMST_MAX_SECTIONS];
  uint32_t nsecs = 0;
  kmst_rd_t top;
  kmst_rd_init(&top, in_payload, in_len);
  top.pos = sizeof(hdr);
  for (uint32_t i = 0; i < hdr.section_count; i++) {
    kmst_sec_hdr_t sh;
    if (!kmst_r_bytes(&top, &sh, sizeof(sh))) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "truncated KMST section header", out_cap);
    }
    const uint8_t *sdata = NULL;
    if (sh.payload_bytes > (uint64_t)(in_len - top.pos) ||
        !kmst_r_slice(&top, (size_t)sh.payload_bytes, &sdata)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "truncated KMST section payload", out_cap);
    }
    secs[nsecs].type = sh.type;
    secs[nsecs].count = sh.count;
    secs[nsecs].data = sdata;
    secs[nsecs].len = (size_t)sh.payload_bytes;
    nsecs++;
  }

  /* Reset worker cleanly before restoring handles & reserving exact SHM spans. */
  if (!reset_all(w)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "failed to reset worker prior to restore", out_cap);
    return false;
  }
  kmtl_shm_destroy(&w->shm_alloc);
  if (!kmtl_shm_init(&w->shm_alloc, w->shm_size)) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed to re-init SHM allocator", out_cap);
  }
  w->used_bytes = 0;
  w->next_handle = hdr.next_handle ? hdr.next_handle : 1u;

  /* Temporary restore tables (freed before return on both success and failure). */
  rst_spv_t *spv_cache = NULL;
  size_t spv_cnt = 0, spv_cap = 0;
  rst_bmeta_t *bmeta = NULL;
  size_t bmeta_cnt = 0, bmeta_cap = 0;
  vk_lib_blob_t **lib_blobs = NULL;
  size_t lib_blob_cnt = 0, lib_blob_cap = 0;
  vk_fn_spec_t **fn_specs = NULL;
  size_t fn_spec_cnt = 0, fn_spec_cap = 0;
  rst_det_t *dets = NULL;
  size_t det_cnt = 0, det_cap = 0;

  bool ok = true;
  bool gpu_fatal = false;
  uint64_t restored_objs = 0;
  uint64_t spv_hits = 0;
  uint64_t max_handle = 0;
  char err_msg[512] = "checkpoint restore failed";

  /* Pass 0: auxiliary Vulkan metadata (slot next_handle, buffer shm_len, SPIR-V cache). */
  for (uint32_t si = 0; si < nsecs && ok; si++) {
    kmst_rd_t r;
    kmst_rd_init(&r, secs[si].data, secs[si].len);
    if (secs[si].type == KMST_SEC_VK_SLOT_NEXT) {
      for (uint32_t k = 0; k < secs[si].count; k++) {
        uint32_t sid = 0;
        uint64_t nh = 0;
        if (!kmst_r_u32(&r, &sid) || !kmst_r_u64(&r, &nh)) { ok = false; break; }
        if ((!filter_slot || sid == target_slot) && nh > w->next_handle) {
          w->next_handle = nh;
        }
      }
    } else if (secs[si].type == KMST_SEC_VK_BUF_META) {
      for (uint32_t k = 0; k < secs[si].count; k++) {
        uint64_t bh = 0, slen = 0;
        uint32_t cid = 0;
        if (!kmst_r_u64(&r, &bh) || !kmst_r_u32(&r, &cid) || !kmst_r_u64(&r, &slen)) {
          ok = false; break;
        }
        if (bmeta_cnt == bmeta_cap) {
          size_t ncap = bmeta_cap ? bmeta_cap * 2u : 32u;
          rst_bmeta_t *nb = realloc(bmeta, ncap * sizeof(*nb));
          if (!nb) { ok = false; break; }
          bmeta = nb;
          bmeta_cap = ncap;
        }
        bmeta[bmeta_cnt++] = (rst_bmeta_t){.handle = bh, .client_id = cid, .shm_len = slen};
      }
    } else if (secs[si].type == KMST_SEC_VK_SPIRV) {
      for (uint32_t k = 0; k < secs[si].count; k++) {
        rst_spv_t ent;
        memset(&ent, 0, sizeof(ent));
        uint8_t is_bin = 0;
        uint64_t slen = 0;
        if (!kmst_r_bytes(&r, ent.sha256, KMST_SHA256_LEN) ||
            !kmst_r_u32(&r, &ent.fn_type) ||
            !kmst_r_u8(&r, &is_bin) ||
            !kmst_r_u32(&r, &ent.binding_mask) ||
            !kmst_r_u32(&r, &ent.readonly_mask) ||
            !kmst_r_u64(&r, &slen) ||
            slen < 20u || (slen & 3u) != 0 || slen > KIDO_AIR2_MAX_SPIRV_BYTES ||
            !kmst_r_slice(&r, (size_t)slen, &ent.spirv)) {
          ok = false; break;
        }
        uint32_t magic = 0;
        memcpy(&magic, ent.spirv, 4u);
        if (magic != 0x07230203u) { ok = false; break; }
        ent.is_binary = (is_bin != 0u);
        ent.spirv_bytes = (size_t)slen;
        if (spv_cnt == spv_cap) {
          size_t ncap = spv_cap ? spv_cap * 2u : 32u;
          rst_spv_t *ns = realloc(spv_cache, ncap * sizeof(*ns));
          if (!ns) { ok = false; break; }
          spv_cache = ns;
          spv_cap = ncap;
        }
        spv_cache[spv_cnt++] = ent;
      }
    }
  }

  /* Pass 1: Clients + Completion Pages. */
  for (uint32_t si = 0; si < nsecs && ok; si++) {
    if (secs[si].type != KMST_SEC_CLIENTS) continue;
    kmst_rd_t r;
    kmst_rd_init(&r, secs[si].data, secs[si].len);
    for (uint32_t k = 0; k < secs[si].count; k++) {
      uint32_t cid = 0, sid = 0, sgen = 0, cflags = 0;
      uint64_t stok = 0;
      if (!kmst_r_u32(&r, &cid) || !kmst_r_u32(&r, &sid) || !kmst_r_u32(&r, &sgen) ||
          !kmst_r_u32(&r, &cflags) || !kmst_r_u64(&r, &stok)) {
        ok = false; break;
      }
      uint64_t comp_off = 0, comp_len = 0, comp_mask = 0;
      uint32_t comp_cnt = 0;
      uint32_t comp_gen[KMTL_MAX_COMPLETION_SLOTS] = {0};
      bool has_cp = (cflags & 8u) != 0u;
      if (has_cp) {
        if (!kmst_r_u64(&r, &comp_off) || !kmst_r_u64(&r, &comp_len) ||
            !kmst_r_u32(&r, &comp_cnt) || !kmst_r_u64(&r, &comp_mask) ||
            !kmst_r_bytes(&r, comp_gen, sizeof(comp_gen))) {
          ok = false; break;
        }
      }
      if ((cflags & 1u) != 0u) continue; /* removed client */
      if (filter_slot && sid != target_slot) continue;
      if (cid == 0) continue;
      if (has_client(w, cid)) {
        snprintf(err_msg, sizeof(err_msg), "duplicate client id on restore");
        ok = false;
        break;
      }

      bool quota_hit = false;
      vk_client_t *slot = alloc_client_slot(w, cid, &quota_hit);
      if (!slot) {
        snprintf(err_msg, sizeof(err_msg), "%s",
                 quota_hit ? "restored clients exceed --max-clients quota" : "host OOM restoring client");
        ok = false;
        break;
      }
      if (has_cp) {
        uint64_t comp_align = (uint64_t)_Alignof(struct kmtl_queue_completion);
        uint64_t min_comp = (uint64_t)comp_cnt * (uint64_t)sizeof(struct kmtl_queue_completion);
        if (comp_len == 0 || comp_off > w->shm_size || comp_len > w->shm_size - comp_off ||
            comp_cnt == 0 || comp_cnt > KMTL_MAX_COMPLETION_SLOTS ||
            min_comp > comp_len || (comp_off & (comp_align - 1ULL)) != 0ULL ||
            !kmtl_shm_reserve(&w->shm_alloc, comp_off, comp_len)) {
          snprintf(err_msg, sizeof(err_msg), "invalid completion page SHM range on restore");
          ok = false;
          break;
        }
        slot->comp_shm_off = comp_off;
        slot->comp_len = comp_len;
        slot->comp_slot_count = comp_cnt;
        slot->comp_used_mask = comp_mask;
        memcpy(slot->comp_slot_gen, comp_gen, sizeof(comp_gen));
        w->used_bytes += comp_len;
#if defined(__aarch64__)
        if (!w->dma_coherent && w->shm_base) {
          arm64_flush_poc_parallel(w, w->shm_base + comp_off, (size_t)comp_len, true);
        }
#endif
      }
      restored_objs++;
    }
  }

  /* Pass 2: Library Blobs. */
  for (uint32_t si = 0; si < nsecs && ok; si++) {
    if (secs[si].type != KMST_SEC_LIB_BLOBS) continue;
    kmst_rd_t r;
    kmst_rd_init(&r, secs[si].data, secs[si].len);
    for (uint32_t k = 0; k < secs[si].count; k++) {
      uint8_t sha[KMST_SHA256_LEN];
      uint32_t kind = 0;
      uint64_t plen = 0;
      const uint8_t *pdata = NULL;
      if (!kmst_r_bytes(&r, sha, KMST_SHA256_LEN) || !kmst_r_u32(&r, &kind) ||
          !kmst_r_u64(&r, &plen) || plen > KIDO_METALLIB_MAX_BYTES ||
          !kmst_r_slice(&r, (size_t)plen, &pdata)) {
        ok = false; break;
      }
      bool dup = false;
      for (size_t j = 0; j < lib_blob_cnt; j++) {
        if (memcmp(lib_blobs[j]->sha256, sha, KMST_SHA256_LEN) == 0) { dup = true; break; }
      }
      if (dup) continue;
      vk_lib_blob_t *b = lib_blob_create(kind, pdata, (size_t)plen);
      if (!b) { ok = false; break; }
      memcpy(b->sha256, sha, KMST_SHA256_LEN);
      if (lib_blob_cnt == lib_blob_cap) {
        size_t ncap = lib_blob_cap ? lib_blob_cap * 2u : 16u;
        vk_lib_blob_t **nl = realloc(lib_blobs, ncap * sizeof(*nl));
        if (!nl) { lib_blob_release(b); ok = false; break; }
        lib_blobs = nl;
        lib_blob_cap = ncap;
      }
      lib_blobs[lib_blob_cnt++] = b;
    }
  }

  /* Pass 3: Function Specs (attach cached SPIR-V or recompile via air2 on miss). */
  for (uint32_t si = 0; si < nsecs && ok; si++) {
    if (secs[si].type != KMST_SEC_FN_SPECS) continue;
    kmst_rd_t r;
    kmst_rd_init(&r, secs[si].data, secs[si].len);
    for (uint32_t k = 0; k < secs[si].count; k++) {
      uint8_t fsha[KMST_SHA256_LEN], lsha[KMST_SHA256_LEN];
      char fname[KMTL_MAX_FN_NAME_LEN + 1u];
      uint64_t plen = 0;
      const uint8_t *pdata = NULL;
      if (!kmst_r_bytes(&r, fsha, KMST_SHA256_LEN) ||
          !kmst_r_bytes(&r, lsha, KMST_SHA256_LEN) ||
          !kmst_r_str_copy(&r, fname, sizeof(fname)) ||
          !kmst_r_u64(&r, &plen) || plen > KMTL_MAX_IN_PAYLOAD ||
          !kmst_r_slice(&r, (size_t)plen, &pdata)) {
        ok = false; break;
      }
      bool dup = false;
      for (size_t j = 0; j < fn_spec_cnt; j++) {
        if (memcmp(fn_specs[j]->sha256, fsha, KMST_SHA256_LEN) == 0) { dup = true; break; }
      }
      if (dup) continue;
      vk_lib_blob_t *lblob = NULL;
      for (size_t j = 0; j < lib_blob_cnt; j++) {
        if (memcmp(lib_blobs[j]->sha256, lsha, KMST_SHA256_LEN) == 0) { lblob = lib_blobs[j]; break; }
      }
      const rst_spv_t *cached = NULL;
      for (size_t j = 0; j < spv_cnt; j++) {
        if (memcmp(spv_cache[j].sha256, fsha, KMST_SHA256_LEN) == 0) { cached = &spv_cache[j]; break; }
      }

      vk_fn_spec_t *spec = NULL;
      if (cached) {
        spec = fn_spec_create(lblob, fname, pdata, (size_t)plen, cached->fn_type, cached->is_binary,
                              cached->binding_mask, cached->readonly_mask,
                              (const uint32_t *)cached->spirv, cached->spirv_bytes);
        if (!spec) { ok = false; break; }
        spv_hits++;
      } else {
        spec = fn_spec_create(lblob, fname, pdata, (size_t)plen, KMTL_FN_TYPE_KERNEL, false,
                              0u, 0u, NULL, 0u);
        if (!spec) { ok = false; break; }
        if (!rst_compile_fn_spec_fallback(w, spec, err_msg, sizeof(err_msg))) {
          fn_spec_release(spec);
          ok = false;
          break;
        }
      }
      memcpy(spec->sha256, fsha, KMST_SHA256_LEN);
      if (fn_spec_cnt == fn_spec_cap) {
        size_t ncap = fn_spec_cap ? fn_spec_cap * 2u : 32u;
        vk_fn_spec_t **nf = realloc(fn_specs, ncap * sizeof(*nf));
        if (!nf) { fn_spec_release(spec); ok = false; break; }
        fn_specs = nf;
        fn_spec_cap = ncap;
      }
      fn_specs[fn_spec_cnt++] = spec;
    }
  }

  /* Pass 4: Live Libraries, Functions, Compute PSOs, Queues, Buffers, Textures, Samplers, DS, Render PSOs. */
  const uint32_t pass_order[] = {
      KMST_SEC_LIBRARIES,
      KMST_SEC_FUNCTIONS,
      KMST_SEC_COMPUTE_PSOS,
      KMST_SEC_QUEUES,
      KMST_SEC_BUFFERS,
      KMST_SEC_TEXTURES,
      KMST_SEC_SAMPLERS,
      KMST_SEC_DEPTH_STENC,
      KMST_SEC_RENDER_PSOS,
  };
  for (size_t pi = 0; pi < sizeof(pass_order) / sizeof(pass_order[0]) && ok; pi++) {
    uint32_t want_type = pass_order[pi];
    for (uint32_t si = 0; si < nsecs && ok; si++) {
      if (secs[si].type != want_type) continue;
      kmst_rd_t r;
      kmst_rd_init(&r, secs[si].data, secs[si].len);

      if (want_type == KMST_SEC_LIBRARIES) {
        for (uint32_t k = 0; k < secs[si].count; k++) {
          uint64_t h = 0;
          uint32_t cid = 0;
          uint8_t sha[KMST_SHA256_LEN];
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_bytes(&r, sha, KMST_SHA256_LEN)) {
            ok = false; break;
          }
          if (!has_client(w, cid)) continue;
          vk_lib_blob_t *lblob = NULL;
          for (size_t j = 0; j < lib_blob_cnt; j++) {
            if (memcmp(lib_blobs[j]->sha256, sha, KMST_SHA256_LEN) == 0) { lblob = lib_blobs[j]; break; }
          }
          if (!rst_restore_library(w, h, cid, lblob)) { ok = false; break; }
          if (h > max_handle) max_handle = h;
          restored_objs++;
        }
      } else if (want_type == KMST_SEC_FUNCTIONS) {
        for (uint32_t k = 0; k < secs[si].count; k++) {
          uint64_t h = 0;
          uint32_t cid = 0;
          uint8_t sha[KMST_SHA256_LEN];
          char dname[256];
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) ||
              !kmst_r_bytes(&r, sha, KMST_SHA256_LEN) || !kmst_r_str_copy(&r, dname, sizeof(dname))) {
            ok = false; break;
          }
          if (!has_client(w, cid)) continue;
          vk_fn_spec_t *spec = NULL;
          for (size_t j = 0; j < fn_spec_cnt; j++) {
            if (memcmp(fn_specs[j]->sha256, sha, KMST_SHA256_LEN) == 0) { spec = fn_specs[j]; break; }
          }
          if (!rst_restore_function(w, h, cid, spec)) { ok = false; break; }
          if (h > max_handle) max_handle = h;
          restored_objs++;
        }
      } else if (want_type == KMST_SEC_COMPUTE_PSOS) {
        for (uint32_t k = 0; k < secs[si].count; k++) {
          uint64_t h = 0, max_tg = 0, flags = 0;
          uint32_t cid = 0;
          uint8_t sha[KMST_SHA256_LEN];
          char dname[256];
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) ||
              !kmst_r_bytes(&r, sha, KMST_SHA256_LEN) ||
              !kmst_r_u64(&r, &max_tg) || !kmst_r_u64(&r, &flags) ||
              !kmst_r_str_copy(&r, dname, sizeof(dname))) {
            ok = false; break;
          }
          if (!has_client(w, cid)) continue;
          vk_fn_spec_t *spec = NULL;
          for (size_t j = 0; j < fn_spec_cnt; j++) {
            if (memcmp(fn_specs[j]->sha256, sha, KMST_SHA256_LEN) == 0) { spec = fn_specs[j]; break; }
          }
          if (!rst_restore_compute_pso(w, h, cid, spec, max_tg, flags)) { ok = false; break; }
          if (h > max_handle) max_handle = h;
          restored_objs++;
        }
      } else if (want_type == KMST_SEC_QUEUES) {
        for (uint32_t k = 0; k < secs[si].count; k++) {
          uint64_t h = 0, sub = 0, comp = 0, ferr = 0, lstart = 0, lend = 0;
          uint32_t cid = 0, csidx = 0, cgen = 0, ecnt = 0;
          vk_seq_timing_t timings[64];
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) ||
              !kmst_r_u32(&r, &csidx) || !kmst_r_u32(&r, &cgen) ||
              !kmst_r_u64(&r, &sub) || !kmst_r_u64(&r, &comp) || !kmst_r_u64(&r, &ferr) ||
              !kmst_r_u64(&r, &lstart) || !kmst_r_u64(&r, &lend) ||
              !kmst_r_bytes(&r, timings, sizeof(timings)) || !kmst_r_u32(&r, &ecnt) || ecnt > 64u) {
            ok = false; break;
          }
          for (uint32_t ei = 0; ei < ecnt; ei++) {
            uint64_t eseq = 0;
            char emsg[256];
            if (!kmst_r_u64(&r, &eseq) || !kmst_r_str_copy(&r, emsg, sizeof(emsg))) {
              ok = false; break;
            }
          }
          if (!ok || !has_client(w, cid)) continue;
          size_t qidx = w->queues_cap;
          for (size_t qj = 0; qj < w->queues_cap; qj++) {
            if (!w->queues[qj].active) { qidx = qj; break; }
          }
          if (qidx == w->queues_cap) {
            size_t ncap = w->queues_cap ? w->queues_cap * 2u : 32u;
            vk_queue_t *nq = realloc(w->queues, ncap * sizeof(*nq));
            if (!nq) { ok = false; break; }
            memset(nq + w->queues_cap, 0, (ncap - w->queues_cap) * sizeof(*nq));
            w->queues = nq;
            w->queues_cap = ncap;
          }
          vk_queue_t *q = &w->queues[qidx];
          memset(q, 0, sizeof(*q));
          q->active = true;
          q->handle = h;
          q->client_id = cid;
          q->submitted_seq = sub;
          q->completed_seq = comp;
          q->published_seq = comp;
          q->last_start_ns = lstart;
          q->last_end_ns = lend;
          q->comp_slot_idx = csidx;
          q->comp_gen = cgen;
          memcpy(q->timings, timings, sizeof(timings));
          if (h > max_handle) max_handle = h;
          restored_objs++;
        }
      } else if (want_type == KMST_SEC_BUFFERS) {
        for (uint32_t k = 0; k < secs[si].count; k++) {
          uint64_t h = 0, ropts = 0, soff = 0, alen = 0, rlen = 0, dlen = 0;
          uint32_t cid = 0, sid = 0, is_priv = 0;
          uint8_t dkind = 0;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_u32(&r, &sid) ||
              !kmst_r_u32(&r, &is_priv) || !kmst_r_u64(&r, &ropts) ||
              !kmst_r_u64(&r, &soff) || !kmst_r_u64(&r, &alen) || !kmst_r_u64(&r, &rlen) ||
              !kmst_r_u8(&r, &dkind) || !kmst_r_u64(&r, &dlen)) {
            ok = false; break;
          }
          const uint8_t *raw = NULL;
          if (dlen > 0 && (dlen > (uint64_t)SIZE_MAX || !kmst_r_slice(&r, (size_t)dlen, &raw))) {
            ok = false; break;
          }
          if (!has_client(w, cid)) continue;
          if (filter_slot && sid != target_slot) continue;
          uint64_t slen = alen;
          for (size_t j = 0; j < bmeta_cnt; j++) {
            if (bmeta[j].handle == h && bmeta[j].client_id == cid && bmeta[j].shm_len >= alen) {
              slen = bmeta[j].shm_len;
              break;
            }
          }
          if (!rst_restore_buffer(w, h, cid, ropts, soff, alen, rlen, slen)) {
            snprintf(err_msg, sizeof(err_msg), "failed restoring buffer handle %llu",
                     (unsigned long long)h);
            ok = false;
            break;
          }
          if (h > max_handle) max_handle = h;
          restored_objs++;
        }
      } else if (want_type == KMST_SEC_TEXTURES) {
        for (uint32_t k = 0; k < secs[si].count; k++) {
          uint64_t h = 0;
          uint32_t cid = 0, tflags = 0;
          struct kmtl_texture_desc td;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_u32(&r, &tflags) ||
              !kmst_r_bytes(&r, &td, sizeof(td))) {
            ok = false; break;
          }
          bool belongs = has_client(w, cid);
          if (!belongs) {
            if (!rst_upload_tex_subimgs(w, &r, NULL, NULL, false, &gpu_fatal)) { ok = false; break; }
            continue;
          }
          if ((tflags & KMST_TEX_FLAG_DETACH) != 0u) {
            vk_image_backing_t *bk = NULL;
            bool can_lin = false;
            if (!rst_create_image_backing(w, &td, &bk, NULL, NULL, &can_lin)) { ok = false; break; }
            if (!rst_upload_tex_subimgs(w, &r, bk, &td, true, &gpu_fatal)) {
              if ((!gpu_fatal && !w->aux_gpu_fault) || vkDeviceWaitIdle(w->device) == VK_SUCCESS) {
                backing_release(w, bk);
              }
              ok = false;
              break;
            }
            if (det_cnt == det_cap) {
              size_t ncap = det_cap ? det_cap * 2u : 8u;
              rst_det_t *nd = realloc(dets, ncap * sizeof(*nd));
              if (!nd) { backing_release(w, bk); ok = false; break; }
              dets = nd;
              det_cap = ncap;
            }
            dets[det_cnt++] = (rst_det_t){.syn_id = h, .bk = bk, .desc = td, .can_linear_blit = can_lin};
            continue;
          }

          bool is_view = (td.flags & KMTL_TEX_DESC_FLAG_VIEW) != 0u;
          vk_image_backing_t *bk = NULL;
          kido_vk_pixfmt_t pf;
          VkImageType img_type = VK_IMAGE_TYPE_2D;
          VkImageViewType view_type = VK_IMAGE_VIEW_TYPE_2D;
          uint32_t width = 1, height = 1, depth = 1, mips = 1, arr = 1, slices = 1, samples = 1;
          uint32_t smode = td.storage_mode, usage = td.usage, base_lvl = 0, base_slc = 0;
          uint32_t mpf = td.pixel_format, mtt = td.texture_type;
          bool can_lin = false;

          if (is_view) {
            vk_texture_t *par = find_texture(w, td.parent_handle, cid);
            rst_det_t *dpar = NULL;
            if (!par) {
              for (size_t j = 0; j < det_cnt; j++) {
                if (dets[j].syn_id == td.parent_handle) { dpar = &dets[j]; break; }
              }
            }
            if (!par && !dpar) { ok = false; break; }
            if (mpf == 0) mpf = par ? par->mtl_pixel_format : dpar->desc.pixel_format;
            if (!kido_vk_map_pixel_format(mpf, w->fallback_d32s8, &pf) ||
                !kido_vk_map_texture_type(mtt, &img_type, &view_type)) {
              ok = false; break;
            }
            bk = par ? par->backing : dpar->bk;
            uint32_t par_mips = par ? par->mip_levels : bk->mip_levels;
            uint32_t par_slices = par ? par->total_slices : bk->array_layers;
            uint32_t v_mips = td.level_count ? td.level_count : 1u;
            uint32_t v_slices = td.slice_count ? td.slice_count : 1u;
            if (td.base_level >= par_mips || v_mips > par_mips - td.base_level ||
                td.base_slice >= par_slices || v_slices > par_slices - td.base_slice) {
              ok = false; break;
            }
            if (view_type == VK_IMAGE_VIEW_TYPE_CUBE && v_slices != 6u) {
              ok = false; break;
            }
            if (view_type == VK_IMAGE_VIEW_TYPE_CUBE_ARRAY &&
                (!w->has_image_cube_array || (v_slices % 6u) != 0u)) {
              ok = false; break;
            }
            bk->ref_count++;
            uint32_t pw = par ? par->width : bk->width;
            uint32_t ph = par ? par->height : bk->height;
            uint32_t pd = par ? par->depth : bk->depth;
            base_lvl = (par ? par->base_level : 0u) + td.base_level;
            base_slc = (par ? par->base_slice : 0u) + td.base_slice;
            mips = v_mips;
            slices = v_slices;
            arr = (mtt == 5u || mtt == 6u) ? (slices / 6u) : slices;
            width = (pw >> td.base_level) ? (pw >> td.base_level) : 1u;
            height = (ph >> td.base_level) ? (ph >> td.base_level) : 1u;
            depth = (pd >> td.base_level) ? (pd >> td.base_level) : 1u;
            samples = par ? par->sample_count : bk->sample_count;
            smode = par ? par->storage_mode : dpar->desc.storage_mode;
            usage = par ? par->usage : dpar->desc.usage;
            can_lin = par ? par->can_linear_blit : dpar->can_linear_blit;
            if (!rst_upload_tex_subimgs(w, &r, NULL, NULL, false, &gpu_fatal)) {
              backing_release(w, bk);
              ok = false;
              break;
            }
          } else {
            if (!rst_create_image_backing(w, &td, &bk, &pf, &view_type, &can_lin)) {
              ok = false; break;
            }
            width = bk->width;
            height = bk->height;
            depth = bk->depth;
            mips = bk->mip_levels;
            slices = bk->array_layers;
            arr = td.array_length ? td.array_length : 1u;
            samples = bk->sample_count;
            if (!rst_upload_tex_subimgs(w, &r, bk, &td, true, &gpu_fatal)) {
              if ((!gpu_fatal && !w->aux_gpu_fault) || vkDeviceWaitIdle(w->device) == VK_SUCCESS) {
                backing_release(w, bk);
              }
              ok = false;
              break;
            }
          }

          VkComponentMapping swizzle = {
              .r = VK_COMPONENT_SWIZZLE_IDENTITY,
              .g = VK_COMPONENT_SWIZZLE_IDENTITY,
              .b = VK_COMPONENT_SWIZZLE_IDENTITY,
              .a = VK_COMPONENT_SWIZZLE_IDENTITY,
          };
          if (td.flags & KMTL_TEX_DESC_FLAG_SWIZZLE) {
            swizzle.r = kido_vk_map_swizzle(td.swizzle[0]);
            swizzle.g = kido_vk_map_swizzle(td.swizzle[1]);
            swizzle.b = kido_vk_map_swizzle(td.swizzle[2]);
            swizzle.a = kido_vk_map_swizzle(td.swizzle[3]);
          } else if (pf.is_a8_swizzle) {
            swizzle.r = VK_COMPONENT_SWIZZLE_ZERO;
            swizzle.g = VK_COMPONENT_SWIZZLE_ZERO;
            swizzle.b = VK_COMPONENT_SWIZZLE_ZERO;
            swizzle.a = VK_COMPONENT_SWIZZLE_R;
          }
          VkImageAspectFlags sasp = pf.is_depth     ? VK_IMAGE_ASPECT_DEPTH_BIT
                                    : pf.is_stencil ? VK_IMAGE_ASPECT_STENCIL_BIT
                                                    : VK_IMAGE_ASPECT_COLOR_BIT;
          VkImageViewCreateInfo svci = {
              .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
              .image = bk->image,
              .viewType = view_type,
              .format = pf.vk_format,
              .components = swizzle,
              .subresourceRange = {
                  .aspectMask = sasp,
                  .baseMipLevel = base_lvl,
                  .levelCount = mips,
                  .baseArrayLayer = base_slc,
                  .layerCount = (mtt == 7u) ? 1u : slices,
              },
          };
          VkImageView sample_view = VK_NULL_HANDLE;
          if (vkCreateImageView(w->device, &svci, NULL, &sample_view) != VK_SUCCESS) {
            backing_release(w, bk);
            ok = false;
            break;
          }
          VkImageView attach_view = VK_NULL_HANDLE;
          if (mips == 1u && slices == 1u && depth == 1u && view_type == VK_IMAGE_VIEW_TYPE_2D) {
            if (pf.aspect_mask == sasp) {
              attach_view = sample_view;
            } else {
              VkImageViewCreateInfo avci = svci;
              avci.subresourceRange.aspectMask = pf.aspect_mask;
              if (vkCreateImageView(w->device, &avci, NULL, &attach_view) != VK_SUCCESS) {
                vkDestroyImageView(w->device, sample_view, NULL);
                backing_release(w, bk);
                ok = false;
                break;
              }
            }
          }

          size_t tidx = w->textures_cap;
          for (size_t tj = 0; tj < w->textures_cap; tj++) {
            if (!w->textures[tj].active) { tidx = tj; break; }
          }
          if (tidx == w->textures_cap) {
            size_t ncap = w->textures_cap ? w->textures_cap * 2u : 64u;
            vk_texture_t *nt = realloc(w->textures, ncap * sizeof(*nt));
            if (!nt) {
              if (attach_view && attach_view != sample_view) vkDestroyImageView(w->device, attach_view, NULL);
              vkDestroyImageView(w->device, sample_view, NULL);
              backing_release(w, bk);
              ok = false;
              break;
            }
            memset(nt + w->textures_cap, 0, (ncap - w->textures_cap) * sizeof(*nt));
            w->textures = nt;
            w->textures_cap = ncap;
          }
          vk_texture_t *t = &w->textures[tidx];
          memset(t, 0, sizeof(*t));
          t->active = true;
          t->handle = h;
          t->client_id = cid;
          t->backing = bk;
          t->sample_view = sample_view;
          t->attach_view = attach_view;
          t->mtl_texture_type = mtt;
          t->mtl_pixel_format = mpf;
          t->pixfmt = pf;
          t->width = width;
          t->height = height;
          t->depth = depth;
          t->mip_levels = mips;
          t->array_length = arr;
          t->total_slices = slices;
          t->sample_count = samples;
          t->storage_mode = smode;
          t->usage = usage;
          t->base_level = base_lvl;
          t->base_slice = base_slc;
          t->view_type = view_type;
          t->swizzle = swizzle;
          t->is_view = is_view;
          t->can_linear_blit = can_lin;
          t->desc = td;
          if (h > max_handle) max_handle = h;
          restored_objs++;
        }
      } else if (want_type == KMST_SEC_SAMPLERS) {
        for (uint32_t k = 0; k < secs[si].count; k++) {
          uint64_t h = 0;
          uint32_t cid = 0;
          struct kmtl_sampler_desc sd;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_bytes(&r, &sd, sizeof(sd))) {
            ok = false; break;
          }
          if (!has_client(w, cid)) continue;
          if (!rst_restore_sampler(w, h, cid, &sd)) { ok = false; break; }
          if (h > max_handle) max_handle = h;
          restored_objs++;
        }
      } else if (want_type == KMST_SEC_DEPTH_STENC) {
        for (uint32_t k = 0; k < secs[si].count; k++) {
          uint64_t h = 0;
          uint32_t cid = 0;
          struct kmtl_depth_stencil_desc dsd;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_bytes(&r, &dsd, sizeof(dsd))) {
            ok = false; break;
          }
          if (!has_client(w, cid)) continue;
          if (!rst_restore_depth_stencil(w, h, cid, &dsd)) { ok = false; break; }
          if (h > max_handle) max_handle = h;
          restored_objs++;
        }
      } else if (want_type == KMST_SEC_RENDER_PSOS) {
        for (uint32_t k = 0; k < secs[si].count; k++) {
          uint64_t h = 0, plen = 0;
          uint32_t cid = 0;
          uint8_t vsha[KMST_SHA256_LEN], fsha[KMST_SHA256_LEN];
          uint8_t has_frag = 0;
          const uint8_t *pdata = NULL;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) ||
              !kmst_r_bytes(&r, vsha, KMST_SHA256_LEN) || !kmst_r_u8(&r, &has_frag) ||
              !kmst_r_bytes(&r, fsha, KMST_SHA256_LEN) || !kmst_r_u64(&r, &plen) ||
              plen > 65536u || !kmst_r_slice(&r, (size_t)plen, &pdata)) {
            ok = false; break;
          }
          if (!has_client(w, cid)) continue;
          vk_fn_spec_t *vspec = NULL, *fspec = NULL;
          for (size_t j = 0; j < fn_spec_cnt; j++) {
            if (memcmp(fn_specs[j]->sha256, vsha, KMST_SHA256_LEN) == 0) vspec = fn_specs[j];
            if (has_frag && memcmp(fn_specs[j]->sha256, fsha, KMST_SHA256_LEN) == 0) fspec = fn_specs[j];
          }
          if (!rst_restore_render_pso(w, h, cid, vspec, has_frag ? fspec : NULL, pdata, (size_t)plen)) {
            ok = false; break;
          }
          if (h > max_handle) max_handle = h;
          restored_objs++;
        }
      }
    }
  }

  if ((!gpu_fatal && !w->aux_gpu_fault) || vkDeviceWaitIdle(w->device) == VK_SUCCESS) {
    for (size_t i = 0; i < det_cnt; i++) backing_release(w, dets[i].bk);
  }
  free(dets);
  for (size_t i = 0; i < fn_spec_cnt; i++) fn_spec_release(fn_specs[i]);
  free(fn_specs);
  for (size_t i = 0; i < lib_blob_cnt; i++) lib_blob_release(lib_blobs[i]);
  free(lib_blobs);
  free(bmeta);
  free(spv_cache);

  if (!ok) {
    if (gpu_fatal || w->aux_gpu_fault) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "GPU transfer failed during restore", out_cap);
      return false;
    }
    (void)reset_all(w);
    return send_err(w->sock_fd, KMTL_ERR_IO, err_msg, out_cap);
  }
  if (w->next_handle <= max_handle) w->next_handle = max_handle + 1u;

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.arg0 = restored_objs;
  resp.arg1 = spv_hits;
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

static bool handle_vmm_restore(worker_t *w,
                               const struct kmtl_req_hdr *req,
                               const uint8_t *in_payload,
                               uint32_t in_len,
                               uint32_t out_cap) {
  return handle_vmm_restore_buf(w, req, in_payload, (size_t)in_len, out_cap);
}

static bool handle_vmm_restore_fd(worker_t *w,
                                  const struct kmtl_req_hdr *req,
                                  uint32_t out_cap,
                                  int *passed_fd) {
  int fd = (passed_fd) ? *passed_fd : -1;
  if (fd < 0) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "missing restore fd", out_cap);
  }
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(kmst_header_t)) {
    close(fd);
    *passed_fd = -1;
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid or truncated restore fd", out_cap);
  }
  uint64_t fsize = (uint64_t)st.st_size;
  if (req->arg1 != 0 && fsize != req->arg1) {
    close(fd);
    *passed_fd = -1;
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "restore fd size mismatch", out_cap);
  }
  if (fsize > (uint64_t)SIZE_MAX) {
    close(fd);
    *passed_fd = -1;
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "restore fd exceeds address space", out_cap);
  }
  void *mapped = mmap(NULL, (size_t)fsize, PROT_READ, MAP_PRIVATE, fd, 0);
  if (mapped == MAP_FAILED) {
    close(fd);
    *passed_fd = -1;
    return send_err(w->sock_fd, KMTL_ERR_IO, "mmap restore fd failed", out_cap);
  }
  (void)madvise(mapped, (size_t)fsize, MADV_SEQUENTIAL);
  bool ok = handle_vmm_restore_buf(w, req, (const uint8_t *)mapped, (size_t)fsize, out_cap);
  munmap(mapped, (size_t)fsize);
  close(fd);
  *passed_fd = -1;
  return ok;
}

#endif /* KIDO_VK_CKPT_IMPL_H */
