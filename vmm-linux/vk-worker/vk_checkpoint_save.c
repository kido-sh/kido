/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_checkpoint_internal.h"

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


static uint32_t ckpt_tex_aspect_count(const kido_vk_pixfmt_t *pf) {
  return (pf->is_depth && pf->is_stencil) ? 2u : 1u;
}

bool ckpt_compute_subimg(uint32_t mtl_tex_type,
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

bool ckpt_tex_xfer_slab(worker_t *w,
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
  bool pack_a8 = bk->pixfmt.is_a8_swizzle;

  uint64_t stage_bpr = si->bpr;
  uint64_t stage_bpi = si->bpi;
  uint64_t stage_total = si->total_bytes;
  if (pack_a8) {
    if (si->total_bytes > UINT64_MAX / 4ULL || si->bpi > UINT64_MAX / 4ULL ||
        si->bpr > UINT64_MAX / 4ULL) {
      return false;
    }
    stage_bpr = si->bpr * 4ULL;
    stage_bpi = si->bpi * 4ULL;
    stage_total = si->total_bytes * 4ULL;
  }

  /* Only allocate a temporary 1-row staging buffer if a single block-row exceeds slot_staging_bytes. */
  if (stage_bpr > slab_bytes) {
    uint64_t row_alloc = align_up(stage_bpr, 4096u);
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

  bool cvt_d24_to_f32 = (bk->pixfmt.is_d32s8_fallback_d24s8 &&
                         si->vk_aspect == VK_IMAGE_ASPECT_DEPTH_BIT);
  bool mask_d24 = (!cvt_d24_to_f32 &&
                   bk->vk_format == VK_FORMAT_D24_UNORM_S8_UINT &&
                   si->vk_aspect == VK_IMAGE_ASPECT_DEPTH_BIT);
  uint64_t max_touched = 0ULL;

  #define PREP_SLAB(SLAB_BYTES)                                                         \
    do {                                                                                \
      uint64_t psb_ = (SLAB_BYTES);                                                     \
      if (psb_ > 0ULL) {                                                                \
        memset(xfer_ptr, 0, (size_t)psb_);                                              \
        if (psb_ > max_touched) max_touched = psb_;                                     \
      }                                                                                 \
    } while (0)

  #define EMIT_SLAB(STAGE_BYTES, WIRE_BYTES)                                            \
    do {                                                                                \
      uint64_t stg_ = (STAGE_BYTES);                                                    \
      uint64_t sb_ = (WIRE_BYTES);                                                      \
      if (pack_a8) {                                                                    \
        kido_vk_rgba8_to_a8(xfer_ptr, xfer_ptr, (uint32_t)(stg_ / 4ULL));               \
      } else if (cvt_d24_to_f32) {                                                      \
        kido_vk_d24_unorm_to_f32(xfer_ptr, xfer_ptr, (uint32_t)(sb_ / 4ULL));           \
      } else if (mask_d24) {                                                            \
        for (uint64_t bi_ = 0ULL; bi_ + 4ULL <= sb_; bi_ += 4ULL) {                     \
          uint32_t w32_ = 0u;                                                           \
          memcpy(&w32_, xfer_ptr + bi_, 4u);                                            \
          w32_ &= 0x00FFFFFFu;                                                          \
          memcpy(xfer_ptr + bi_, &w32_, 4u);                                            \
        }                                                                               \
      }                                                                                 \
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

  if (ok && stage_total <= slab_bytes) {
    PREP_SLAB(stage_total);
    ok = ckpt_tex_xfer_slab(w, bk, abs_slice, mip, si->vk_aspect, 0u, si->h, 0u, si->d, si->w, xfer_buf, false,
                            &gpu_fatal);
    if (ok) EMIT_SLAB(stage_total, si->total_bytes);
  } else if (ok && stage_bpi <= slab_bytes) {
    uint32_t max_z = (uint32_t)(slab_bytes / stage_bpi);
    if (max_z == 0) max_z = 1u;
    for (uint32_t z = 0; z < si->d && ok; ) {
      uint32_t cz = si->d - z;
      if (cz > max_z) cz = max_z;
      uint64_t stg_len = (uint64_t)cz * stage_bpi;
      uint64_t sb_len = (uint64_t)cz * si->bpi;
      PREP_SLAB(stg_len);
      ok = ckpt_tex_xfer_slab(w, bk, abs_slice, mip, si->vk_aspect, 0u, si->h, z, cz, si->w, xfer_buf, false,
                              &gpu_fatal);
      if (ok) EMIT_SLAB(stg_len, sb_len);
      z += cz;
    }
  } else if (ok) {
    uint64_t max_brows = slab_bytes / stage_bpr;
    if (max_brows == 0) max_brows = 1ULL;
    for (uint32_t z = 0; z < si->d && ok; z++) {
      for (uint64_t brow = 0; brow < si->bh && ok; ) {
        uint64_t cb = si->bh - brow;
        if (cb > max_brows) cb = max_brows;
        uint32_t y_off = (uint32_t)(brow * si->block_h);
        uint64_t y_end = (brow + cb) * si->block_h;
        if (y_end > si->h) y_end = si->h;
        uint32_t y_ext = (uint32_t)(y_end - y_off);
        uint64_t stg_len = cb * stage_bpr;
        uint64_t sb_len = cb * si->bpr;
        PREP_SLAB(stg_len);
        ok = ckpt_tex_xfer_slab(w, bk, abs_slice, mip, si->vk_aspect, y_off, y_ext, z, 1u, si->w, xfer_buf, false,
                                &gpu_fatal);
        if (ok) EMIT_SLAB(stg_len, sb_len);
        brow += cb;
      }
    }
  }
  #undef EMIT_SLAB
  #undef PREP_SLAB

  if (gpu_fatal && out_gpu_fatal) *out_gpu_fatal = true;
  bool idle_ok = (!gpu_fatal && !w->aux_gpu_fault) || vkDeviceWaitIdle(w->device) == VK_SUCCESS;
  if (idle_ok) {
    if (owned_tmp) {
      memset(xfer_ptr, 0, (size_t)slab_bytes);
      vkUnmapMemory(w->device, xfer_mem);
      vkDestroyBuffer(w->device, xfer_buf, NULL);
      vkFreeMemory(w->device, xfer_mem, NULL);
    } else if (max_touched > 0ULL) {
      memset(xfer_ptr, 0, (size_t)max_touched);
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
  if (bk->sw_astc_mtl_fmt != 0u && bk->astc_shadow != NULL) {
    /* Serialize original compressed ASTC bytes directly from shadow without GPU readback. */
    kido_vk_pixfmt_t astc_pf;
    if (!kido_vk_map_pixel_format(bk->sw_astc_mtl_fmt, false, &astc_pf)) {
      return kmst_sink_w_u32(sink, 0u);
    }
    uint32_t slices = bk->array_layers ? bk->array_layers : 1u;
    uint32_t mips = bk->mip_levels ? bk->mip_levels : 1u;
    if (!kmst_sink_w_u32(sink, slices * mips)) return false;
    for (uint32_t s = 0u; s < slices; s++) {
      for (uint32_t m = 0u; m < mips; m++) {
        ckpt_subimg_t si;
        if (!ckpt_compute_subimg(td->texture_type, bk->width, bk->height, bk->depth, &astc_pf,
                                 m, 0u, &si)) {
          return false;
        }
        if (!kmst_sink_w_u32(sink, s) || !kmst_sink_w_u32(sink, m) ||
            !kmst_sink_w_u32(sink, si.aspect_code) || !kmst_sink_w_u32(sink, si.w) ||
            !kmst_sink_w_u32(sink, si.h) || !kmst_sink_w_u32(sink, si.d) ||
            !kmst_sink_w_u64(sink, si.bpr) || !kmst_sink_w_u64(sink, si.bpi)) {
          return false;
        }
        uint64_t sub_bytes = 0ULL;
        const uint8_t *sub_data =
            kido_astc_shadow_get_subimg(bk->astc_shadow, s, m, &sub_bytes, NULL, NULL, NULL);
        if (!sub_data) {
          if (!kmst_sink_w_u8(sink, (uint8_t)KMST_DATA_NONE) || !kmst_sink_w_u64(sink, 0ULL)) {
            return false;
          }
        } else if (sub_bytes != si.total_bytes) {
          return false;
        } else if (kido_astc_shadow_subimg_has_unwritten(bk->astc_shadow, s, m)) {
          /* Patch unwritten blocks to transparent-black void-extent while preserving explicitly
           * written 0x00*16 error blocks across both SW-ASTC and HW-ASTC restores. */
          uint8_t *patched = (uint8_t *)malloc((size_t)sub_bytes);
          if (!patched) return false;
          bool ok = kido_astc_shadow_copy_subimg_for_hw(bk->astc_shadow, s, m, patched,
                                                        (size_t)sub_bytes) &&
                    kmst_sink_w_u8(sink, (uint8_t)KMST_DATA_RAW) &&
                    kmst_sink_w_u64(sink, sub_bytes) &&
                    kmst_sink_write(sink, patched, (size_t)sub_bytes);
          free(patched);
          if (!ok) return false;
        } else {
          /* Emit RAW directly for fully populated ASTC subimages so explicitly written all-zero
           * blocks retain their ASTC error-block semantics across checkpoint restore. */
          if (!kmst_sink_w_u8(sink, (uint8_t)KMST_DATA_RAW) ||
              !kmst_sink_w_u64(sink, sub_bytes) ||
              !kmst_sink_write(sink, sub_data, (size_t)sub_bytes)) {
            return false;
          }
        }
      }
    }
    return true;
  }
  kido_vk_pixfmt_t pf;
  if (!worker_resolve_tex_pixfmt(w, td->pixel_format, bk->sw_bc_mtl_fmt != 0u, &pf, NULL)) {
    return kmst_sink_w_u32(sink, 0u);
  }
  if (pf.is_ycbcr_2p) {
    uint32_t planes = bk->plane1_backing ? 2u : 1u;
    if (!kmst_sink_w_u32(sink, planes)) return false;
    for (uint32_t pl = 0u; pl < planes; pl++) {
      vk_image_backing_t *pbk = (pl == 0u) ? bk : bk->plane1_backing;
      kido_vk_pixfmt_t ppf = pf;
      if (pl == 1u) {
        ppf.vk_format = pf.plane1_vk_format;
        ppf.block_bytes = pf.plane1_block_bytes;
      }
      ckpt_subimg_t si;
      if (!ckpt_compute_subimg(2u, pbk->width, pbk->height, 1u, &ppf, 0u, 0u, &si)) {
        return false;
      }
      if (!kmst_sink_w_u32(sink, pl) || !kmst_sink_w_u32(sink, 0u) ||
          !kmst_sink_w_u32(sink, si.aspect_code) || !kmst_sink_w_u32(sink, si.w) ||
          !kmst_sink_w_u32(sink, si.h) || !kmst_sink_w_u32(sink, si.d) ||
          !kmst_sink_w_u64(sink, si.bpr) || !kmst_sink_w_u64(sink, si.bpi)) {
        return false;
      }
      if (pbk->mip_layouts[0] == VK_IMAGE_LAYOUT_UNDEFINED ||
          (pbk->needs_clear_mip_mask & 1u) != 0u) {
        if (!kmst_sink_w_u8(sink, (uint8_t)KMST_DATA_NONE) || !kmst_sink_w_u64(sink, 0ULL)) {
          return false;
        }
        continue;
      }
      if (!ckpt_stream_subimg_out(w, sink, pbk, 2u, 0u, 0u, &si, out_gpu_fatal)) {
        return false;
      }
    }
    return true;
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
        if (m < 16u && (bk->mip_layouts[m] == VK_IMAGE_LAYOUT_UNDEFINED ||
                        (bk->needs_clear_mip_mask & (1u << m)) != 0u)) {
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


static uint64_t rst_hash_sha(uint64_t seed, const uint8_t sha[KMST_SHA256_LEN]) {
  uint64_t h0 = 0, h1 = 0, h2 = 0, h3 = 0;
  memcpy(&h0, sha + 0u, 8u);
  memcpy(&h1, sha + 8u, 8u);
  memcpy(&h2, sha + 16u, 8u);
  memcpy(&h3, sha + 24u, 8u);
  uint64_t a = rst_mix64(seed, h0) ^ rst_mix64(seed ^ 0x517cc1b727220a95ULL, h1);
  uint64_t b = rst_mix64(seed ^ 0x2545f4914f6cdd1dULL, h2) ^ rst_mix64(seed ^ 0x94d049bb133111ebULL, h3);
  return rst_mix64(seed, a ^ (b * 0x9e3779b97f4a7c15ULL));
}

void rst_sha_map_free(rst_sha_map_t *m) {
  free(m->slots);
  m->slots = NULL;
  m->cap = 0;
  m->count = 0;
  m->seed = 0;
}

bool rst_sha_map_find(const rst_sha_map_t *m,
                             const uint8_t sha[KMST_SHA256_LEN],
                             size_t *out_idx) {
  if (!m->slots || m->cap == 0) return false;
  size_t mask = m->cap - 1u;
  size_t pos = (size_t)rst_hash_sha(m->seed, sha) & mask;
  size_t probes = 0u;
  for (;;) {
    if (m->slots[pos].idx_plus1 == 0u) return false;
    if (memcmp(m->slots[pos].key, sha, KMST_SHA256_LEN) == 0) {
      if (out_idx) *out_idx = (size_t)(m->slots[pos].idx_plus1 - 1u);
      return true;
    }
    if (++probes > RST_MAX_PROBE_LEN) return false;
    pos = (pos + 1u) & mask;
  }
}

bool rst_sha_map_put(rst_sha_map_t *m,
                            const uint8_t sha[KMST_SHA256_LEN],
                            size_t idx) {
  if (idx >= (size_t)(UINT32_MAX - 1u)) return false;
  if (m->seed == 0ULL) m->seed = kido_vk_random_u64();
  if (m->cap == 0 || (m->count + 1u) * 2u > m->cap) {
    size_t ncap = m->cap ? m->cap * 2u : 64u;
    if (ncap < m->cap || ncap > SIZE_MAX / sizeof(rst_sha_slot_t)) return false;
    rst_sha_slot_t *ns = calloc(ncap, sizeof(*ns));
    if (!ns) return false;
    size_t nmask = ncap - 1u;
    for (size_t i = 0; i < m->cap; i++) {
      if (m->slots[i].idx_plus1 == 0u) continue;
      size_t p = (size_t)rst_hash_sha(m->seed, m->slots[i].key) & nmask;
      size_t probes = 0u;
      while (ns[p].idx_plus1 != 0u) {
        if (++probes > RST_MAX_PROBE_LEN) { free(ns); return false; }
        p = (p + 1u) & nmask;
      }
      ns[p] = m->slots[i];
    }
    free(m->slots);
    m->slots = ns;
    m->cap = ncap;
  }
  size_t mask = m->cap - 1u;
  size_t pos = (size_t)rst_hash_sha(m->seed, sha) & mask;
  size_t probes = 0u;
  while (m->slots[pos].idx_plus1 != 0u) {
    if (memcmp(m->slots[pos].key, sha, KMST_SHA256_LEN) == 0) return false;
    if (++probes > RST_MAX_PROBE_LEN) return false;
    pos = (pos + 1u) & mask;
  }
  memcpy(m->slots[pos].key, sha, KMST_SHA256_LEN);
  m->slots[pos].idx_plus1 = (uint32_t)(idx + 1u);
  m->count++;
  return true;
}


void rst_pair_map_free(rst_pair_map_t *m) {
  free(m->slots);
  m->slots = NULL;
  m->cap = 0;
  m->count = 0;
  m->seed = 0;
}

bool rst_pair_map_find(const rst_pair_map_t *m, uint64_t k0, uint64_t k1, uint64_t *out_val) {
  if (!m->slots || m->cap == 0) return false;
  size_t mask = m->cap - 1u;
  size_t pos = (size_t)rst_hash_pair(m->seed, k0, k1) & mask;
  size_t probes = 0u;
  while (m->slots[pos].used) {
    if (m->slots[pos].k0 == k0 && m->slots[pos].k1 == k1) {
      if (out_val) *out_val = m->slots[pos].val;
      return true;
    }
    if (++probes > RST_MAX_PROBE_LEN) return false;
    pos = (pos + 1u) & mask;
  }
  return false;
}

bool rst_pair_map_put(rst_pair_map_t *m, uint64_t k0, uint64_t k1, uint64_t val, bool allow_dup) {
  if (m->seed == 0ULL) m->seed = kido_vk_random_u64();
  if (m->cap == 0 || (m->count + 1u) * 2u > m->cap) {
    size_t ncap = m->cap ? m->cap * 2u : 64u;
    if (ncap < m->cap || ncap > SIZE_MAX / sizeof(rst_pair_slot_t)) return false;
    rst_pair_slot_t *ns = calloc(ncap, sizeof(*ns));
    if (!ns) return false;
    size_t nmask = ncap - 1u;
    for (size_t i = 0; i < m->cap; i++) {
      if (!m->slots[i].used) continue;
      size_t p = (size_t)rst_hash_pair(m->seed, m->slots[i].k0, m->slots[i].k1) & nmask;
      size_t probes = 0u;
      while (ns[p].used) {
        if (++probes > RST_MAX_PROBE_LEN) { free(ns); return false; }
        p = (p + 1u) & nmask;
      }
      ns[p] = m->slots[i];
    }
    free(m->slots);
    m->slots = ns;
    m->cap = ncap;
  }
  size_t mask = m->cap - 1u;
  size_t pos = (size_t)rst_hash_pair(m->seed, k0, k1) & mask;
  size_t probes = 0u;
  while (m->slots[pos].used) {
    if (m->slots[pos].k0 == k0 && m->slots[pos].k1 == k1) {
      return allow_dup;
    }
    if (++probes > RST_MAX_PROBE_LEN) return false;
    pos = (pos + 1u) & mask;
  }
  m->slots[pos] = (rst_pair_slot_t){.k0 = k0, .k1 = k1, .val = val, .used = true};
  m->count++;
  return true;
}


typedef struct {
  vk_lib_blob_t **items;
  size_t count;
  size_t cap;
  rst_sha_map_t map;
} ckpt_lib_set_t;

typedef struct {
  vk_fn_spec_t **items;
  size_t count;
  size_t cap;
  rst_sha_map_t map;
} ckpt_fn_set_t;

static bool ckpt_lib_set_add(ckpt_lib_set_t *set, vk_lib_blob_t *b) {
  if (!b) return true;
  if (rst_sha_map_find(&set->map, b->sha256, NULL)) return true;
  if (set->count == set->cap) {
    size_t ncap = 0u;
    vk_lib_blob_t **ni = (vk_lib_blob_t **)safe_grow_array(
        set->items, set->cap, 16u, sizeof(*ni), &ncap, false);
    if (!ni) return false;
    set->items = ni;
    set->cap = ncap;
  }
  if (!rst_sha_map_put(&set->map, b->sha256, set->count)) return false;
  set->items[set->count++] = b;
  return true;
}

static bool ckpt_fn_set_add(ckpt_lib_set_t *lset, ckpt_fn_set_t *fset, vk_fn_spec_t *s) {
  if (!s) return true;
  if (!ckpt_lib_set_add(lset, s->lib_blob)) return false;
  if (rst_sha_map_find(&fset->map, s->sha256, NULL)) return true;
  if (fset->count == fset->cap) {
    size_t ncap = 0u;
    vk_fn_spec_t **ni = (vk_fn_spec_t **)safe_grow_array(
        fset->items, fset->cap, 32u, sizeof(*ni), &ncap, false);
    if (!ni) return false;
    fset->items = ni;
    fset->cap = ncap;
  }
  if (!rst_sha_map_put(&fset->map, s->sha256, fset->count)) return false;
  fset->items[fset->count++] = s;
  return true;
}

static bool ckpt_remaining_timeout_ms(bool has_deadline,
                                      uint64_t deadline_ns,
                                      uint64_t *out_ms,
                                      bool *out_timed_out) {
  if (!has_deadline) {
    *out_ms = 0ULL;
    return true;
  }
  uint64_t now = monotonic_ns();
  if (now >= deadline_ns) {
    if (out_timed_out) *out_timed_out = true;
    *out_ms = 0ULL;
    return false;
  }
  uint64_t rem_ns = deadline_ns - now;
  uint64_t rem_ms = (rem_ns > UINT64_MAX - 999999ULL) ? (rem_ns / 1000000ULL)
                                                      : ((rem_ns + 999999ULL) / 1000000ULL);
  if (rem_ms == 0ULL) rem_ms = 1ULL;
  *out_ms = rem_ms;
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
  } else {
    timeout_ms = w->drain_timeout_ms;
  }
  bool has_deadline = (timeout_ms > 0ULL);
  uint64_t deadline_ns = 0ULL;
  if (has_deadline) {
    uint64_t now = monotonic_ns();
    uint64_t add = (timeout_ms > UINT64_MAX / 1000000ULL) ? UINT64_MAX
                                                          : (timeout_ms * 1000000ULL);
    deadline_ns = (add > UINT64_MAX - now) ? UINT64_MAX : (now + add);
  }
  bool timed_out = false;
  uint64_t rem_ms = 0ULL;
  if (!ckpt_remaining_timeout_ms(has_deadline, deadline_ns, &rem_ms, &timed_out) ||
      !drain_all_inflight_timeout(w, rem_ms, &timed_out) ||
      (async_compiler_has_pending(w) &&
       (!ckpt_remaining_timeout_ms(has_deadline, deadline_ns, &rem_ms, &timed_out) ||
        !async_compiler_drain(w, rem_ms, &timed_out)))) {
    if (timed_out) {
      *out_keep_alive = send_err(w->sock_fd, KMTL_ERR_BUSY, "GPU drain timed out during checkpoint", out_cap);
      return false;
    }
    send_err(w->sock_fd, KMTL_ERR_GPU, "failed to quiesce in-flight GPU work for checkpoint", out_cap);
    return false;
  }
  if (w->seamless.enabled) {
    kido_vk_seamless_poll_retire(w);
    if (w->seamless.device_lost) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "failed to quiesce seamless GPU work for checkpoint", out_cap);
      return false;
    }
    if (w->seamless.inflight_count > 0u) {
      if (!ckpt_remaining_timeout_ms(has_deadline, deadline_ns, &rem_ms, &timed_out) ||
          !kido_vk_seamless_drain_timeout(w, rem_ms, &timed_out)) {
        if (timed_out) {
          *out_keep_alive = send_err(w->sock_fd, KMTL_ERR_BUSY, "GPU drain timed out during checkpoint", out_cap);
          return false;
        }
        send_err(w->sock_fd, KMTL_ERR_GPU, "failed to quiesce seamless GPU work for checkpoint", out_cap);
        return false;
      }
    }
  }
  if (!flush_gpu_dirty_buffers(w, 0u)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "failed to flush GPU-dirty buffers for checkpoint", out_cap);
    return false;
  }
  publish_all_pending_completions(w);
  if (w->queue) {
    VkResult qwr = vkQueueWaitIdle(w->queue);
    if (qwr != VK_SUCCESS) {
      if (qwr == VK_ERROR_DEVICE_LOST && w->seamless.enabled) {
        w->seamless.device_lost = true;
      }
      send_err(w->sock_fd, KMTL_ERR_GPU, "vkQueueWaitIdle failed during checkpoint", out_cap);
      return false;
    }
  }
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
    rst_sha_map_free(&lset.map);
    rst_sha_map_free(&fset.map);
    free(lset.items);
    free(fset.items);
    return false;
  }

  /* Serialize KMST v1 header placeholder + TLV sections directly into sink. */
  kmst_header_t hdr;
  memset(&hdr, 0, sizeof(hdr));
  hdr.magic = KMST_MAGIC;
  hdr.version = KMST_VERSION;
  if (w->display.enabled || w->kms.enabled) {
    hdr.flags |= KMST_HDR_HAS_DISPLAY;
  }
  hdr.host_page_size = w->host_page_size;
  hdr.shm_limit_bytes = w->shm_size;
  hdr.next_handle = w->next_handle;
  uint64_t hdr_base = sink->pos;
  ok = kmst_sink_write(sink, &hdr, sizeof(hdr));
  uint32_t sec_count = 0u;
  uint64_t sh_off = 0, sp_off = 0;
  rst_pair_map_t canon_tex_by_bk = {0};

  /* KMST_SEC_CLIENTS */
  if (ok && kmst_sink_sec_begin(sink, KMST_SEC_CLIENTS, &sh_off, &sp_off)) {
    uint32_t cnt = 0;
    for (size_t i = 0; i < w->clients_cap && ok; i++) {
      const vk_client_t *c = &w->clients[i];
      if (!c->active) continue;
      bool has_cp = (c->comp_len > 0 && c->comp_slot_count > 0);
      uint32_t cflags = allow_gfx | (has_cp ? 8u : 0u) |
                        ((c->client_caps & KMTL_CLIENT_CAP_SHARED_OVERFLOW) ? 32u : 0u) |
                        ((c->client_caps & KMTL_CLIENT_CAP_GUEST_DMABUF) ? 64u : 0u);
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
      if (fset.items[i]->spirv && fset.items[i]->spirv_bytes > 0 &&
          fset.items[i]->immediate_size == 0u) {
        spv_total++;
      }
    }
    if (spv_total > 0) {
      ok = kmst_sink_sec_begin(sink, KMST_SEC_VK_SPIRV, &sh_off, &sp_off);
      for (size_t i = 0; i < fset.count && ok; i++) {
        const vk_fn_spec_t *s = fset.items[i];
        if (!s->spirv || s->spirv_bytes == 0 || s->immediate_size > 0u) continue;
        uint8_t spv_mac[KMST_SHA256_LEN];
        uint8_t is_bin_u8 = s->is_binary ? 1u : 0u;
        kmst_compute_spirv_mac(w->kmst_hmac_key, s->sha256, s->fn_type, is_bin_u8,
                               s->binding_mask, s->readonly_mask, s->spirv, s->spirv_bytes,
                               spv_mac);
        ok = kmst_sink_write(sink, s->sha256, KMST_SHA256_LEN) &&
             kmst_sink_write(sink, spv_mac, KMST_SHA256_LEN) &&
             kmst_sink_w_u32(sink, s->fn_type) &&
             kmst_sink_w_u8(sink, is_bin_u8) &&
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
           kmst_sink_w_u32(sink, b->is_private ? 1u : 0u) &&
           kmst_sink_w_u64(sink, b->resource_options) &&
           kmst_sink_w_u64(sink, b->shm_offset) &&
           kmst_sink_w_u64(sink, b->aligned_len) &&
           kmst_sink_w_u64(sink, b->requested_len);
      if (!ok) break;
      if (b->is_private) {
        if (b->needs_clear || b->aligned_len == 0ULL) {
          ok = kmst_sink_w_u8(sink, (uint8_t)KMST_DATA_ZERO) && kmst_sink_w_u64(sink, 0ULL);
        } else {
          uint64_t kind_off = sink->pos;
          ok = kmst_sink_w_u8(sink, (uint8_t)KMST_DATA_ZERO) && kmst_sink_w_u64(sink, 0ULL);
          bool all_zero = true;
          uint64_t zero_prefix = 0ULL;
          uint64_t slab_bytes = w->slot_staging_bytes;
          uint64_t done = 0ULL;
          if (!w->xfer_staging_ptr || slab_bytes == 0ULL) {
            ok = false;
          }
          while (ok && done < b->aligned_len) {
            uint64_t chunk = b->aligned_len - done;
            if (chunk > slab_bytes) chunk = slab_bytes;
            bool buf_gpu_fatal = false;
            if (!vk_aux_xfer_buffer(w, b->buffer, done, w->xfer_staging_buf, chunk, false,
                                    &buf_gpu_fatal)) {
              if (buf_gpu_fatal && out_gpu_fatal) *out_gpu_fatal = true;
              ok = false;
              break;
            }
            if (all_zero) {
              if (kmst_is_all_zero(w->xfer_staging_ptr, (size_t)chunk)) {
                zero_prefix += chunk;
              } else {
                all_zero = false;
                uint8_t hdr9[9];
                hdr9[0] = (uint8_t)KMST_DATA_RAW;
                memcpy(hdr9 + 1, &b->aligned_len, 8u);
                if (!kmst_sink_patch(sink, kind_off, hdr9, sizeof(hdr9)) ||
                    (zero_prefix > 0ULL && !kmst_sink_write_zeros(sink, zero_prefix)) ||
                    !kmst_sink_write(sink, w->xfer_staging_ptr, (size_t)chunk)) {
                  ok = false;
                }
              }
            } else {
              if (!kmst_sink_write(sink, w->xfer_staging_ptr, (size_t)chunk)) ok = false;
            }
            memset(w->xfer_staging_ptr, 0, (size_t)chunk);
            done += chunk;
          }
        }
      } else {
        ok = kmst_sink_w_u8(sink, (uint8_t)KMST_DATA_NONE) && kmst_sink_w_u64(sink, 0u);
      }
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
             kmst_sink_w_u64(sink, b->is_private ? 0ULL : (b->shm_len ? b->shm_len : b->aligned_len));
      }
      if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_VK_BUF_META, cnt, sh_off, sp_off, &sec_count);
    }
  }

  /* KMST_SEC_TEXTURES (detached parents, canonical roots, IOSurface aliases, then views;
   * swapchain textures are serialized in KMST_SEC_SURFACES). */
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
      if (texture_owned_by_surface(w, t->handle)) continue;
      if (find_texture(w, t->desc.parent_handle, t->client_id) != NULL) continue;
      bool exists = false;
      for (size_t j = 0; j < det_cnt; j++) {
        if (dets[j].bk == t->backing && dets[j].owner_cid == t->client_id) {
          exists = true;
          break;
        }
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
      td.flags &= ~(KMTL_TEX_DESC_FLAG_VIEW | KMTL_TEX_DESC_FLAG_SWIZZLE);
      td.parent_handle = 0ULL;
      uint32_t dflags = (uint32_t)KMST_TEX_FLAG_DETACH;
      if (dets[i].bk->sw_bc_mtl_fmt != 0u) dflags |= (uint32_t)KMST_TEX_FLAG_SW_BC_DECODED;
      ok = kmst_sink_w_u64(sink, dets[i].syn_id) &&
           kmst_sink_w_u32(sink, dets[i].owner_cid) &&
           kmst_sink_w_u32(sink, dflags) &&
           kmst_sink_write(sink, &td, sizeof(td)) &&
           ckpt_emit_tex_pixels(w, sink, dets[i].bk, &td, out_gpu_fatal);
      cnt++;
    }

    /* Record canonical root handle per vk_image_backing_t* for shared IOSurface aliases. */
    for (size_t i = 0; i < w->textures_cap && ok; i++) {
      const vk_texture_t *t = &w->textures[i];
      if (!t->active || t->pending_destroy || t->is_view || !t->backing) continue;
      if (texture_owned_by_surface(w, t->handle)) continue;
      uint64_t bk_key = (uint64_t)(uintptr_t)t->backing;
      if (!rst_pair_map_find(&canon_tex_by_bk, bk_key, 0ULL, NULL)) {
        if (!rst_pair_map_put(&canon_tex_by_bk, bk_key, 0ULL, t->handle, false)) {
          ok = false;
          break;
        }
      }
    }

    for (int pass = 0; pass < 2 && ok; pass++) {
      for (size_t i = 0; i < w->textures_cap && ok; i++) {
        const vk_texture_t *t = &w->textures[i];
        if (!t->active || t->pending_destroy || t->is_view || !t->backing) continue;
        if (texture_owned_by_surface(w, t->handle)) continue;
        uint64_t canon_h = 0ULL;
        bool has_canon = rst_pair_map_find(&canon_tex_by_bk, (uint64_t)(uintptr_t)t->backing,
                                           0ULL, &canon_h);
        bool is_alias = (has_canon && canon_h != t->handle);
        if (pass == 0 && is_alias) continue;
        if (pass == 1 && !is_alias) continue;
        struct kmtl_texture_desc td = t->desc;
        uint32_t rflags = 0u;
        if (is_alias) {
          rflags = (uint32_t)KMST_TEX_FLAG_ALIAS;
          td.parent_handle = canon_h;
        } else if (t->backing->sw_bc_mtl_fmt != 0u) {
          rflags = (uint32_t)KMST_TEX_FLAG_SW_BC_DECODED;
        }
        ok = kmst_sink_w_u64(sink, t->handle) &&
             kmst_sink_w_u32(sink, t->client_id) &&
             kmst_sink_w_u32(sink, rflags) &&
             kmst_sink_write(sink, &td, sizeof(td)) &&
             (is_alias ? kmst_sink_w_u32(sink, 0u)
                       : ckpt_emit_tex_pixels(w, sink, t->backing, &td, out_gpu_fatal));
        cnt++;
      }
    }

    /* Emit views in parent-before-child order so nested views restore deterministically. */
    if (ok && w->textures_cap > 0u) {
      bool *view_emitted = calloc(w->textures_cap, sizeof(*view_emitted));
      if (!view_emitted) {
        ok = false;
      } else {
        bool progress = true;
        while (ok && progress) {
          progress = false;
          for (size_t i = 0u; i < w->textures_cap && ok; i++) {
            const vk_texture_t *t = &w->textures[i];
            if (!t->active || t->pending_destroy || !t->is_view || !t->backing || view_emitted[i]) {
              continue;
            }
            if (texture_owned_by_surface(w, t->handle)) continue;
            ptrdiff_t pidx = find_texture_idx(w, t->desc.parent_handle, t->client_id);
            if (pidx >= 0 && w->textures[(size_t)pidx].is_view &&
                !texture_owned_by_surface(w, w->textures[(size_t)pidx].handle) &&
                !view_emitted[(size_t)pidx]) {
              continue;
            }
            struct kmtl_texture_desc td = t->desc;
            if (pidx < 0) {
              for (size_t j = 0u; j < det_cnt; j++) {
                if (dets[j].bk == t->backing && dets[j].owner_cid == t->client_id) {
                  td.parent_handle = dets[j].syn_id;
                  td.base_level = t->base_level;
                  td.base_slice = t->base_slice;
                  vk_tex_encode_user_swizzle(t->user_swizzle, &td.flags, td.swizzle);
                  break;
                }
              }
            }
            ok = kmst_sink_w_u64(sink, t->handle) &&
                 kmst_sink_w_u32(sink, t->client_id) &&
                 kmst_sink_w_u32(sink, 0u) &&
                 kmst_sink_write(sink, &td, sizeof(td)) &&
                 kmst_sink_w_u32(sink, 0u);
            view_emitted[i] = true;
            progress = true;
            cnt++;
          }
        }
        for (size_t i = 0u; i < w->textures_cap && ok; i++) {
          const vk_texture_t *t = &w->textures[i];
          if (t->active && !t->pending_destroy && t->is_view && t->backing &&
              !texture_owned_by_surface(w, t->handle) && !view_emitted[i]) {
            ok = false;
          }
        }
        free(view_emitted);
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

  /* KMST_SEC_SURFACES (14): Display swapchains & acquired drawable pixels */
  if (ok && kmst_sink_sec_begin(sink, KMST_SEC_SURFACES, &sh_off, &sp_off)) {
    uint32_t cnt = 0u;
    if (w->surfaces_init) {
      for (uint32_t i = 0u; i < w->surfaces.count && ok; i++) {
        const kmtl_surface_t *sf = &w->surfaces.items[i];
        uint32_t sflags = (sf->framebuffer_only ? 1u : 0u) | (sf->display_sync ? 2u : 0u);
        ok = kmst_sink_w_u64(sink, sf->handle) &&
             kmst_sink_w_u32(sink, sf->client_id) &&
             kmst_sink_w_u32(sink, sf->width) &&
             kmst_sink_w_u32(sink, sf->height) &&
             kmst_sink_w_u32(sink, sf->pixel_format) &&
             kmst_sink_w_u32(sink, sf->drawable_count) &&
             kmst_sink_w_u32(sink, sflags) &&
             kmst_sink_w_u32(sink, sf->generation) &&
             kmst_sink_w_u64(sink, sf->next_drawable_id) &&
             kmst_sink_w_u32(sink, sf->cursor);
        for (uint32_t k = 0u; k < sf->drawable_count && ok; k++) {
          const kmtl_swap_slot_t *sl = &sf->slots[k];
          ok = kmst_sink_w_u64(sink, sl->tex_handle) &&
               kmst_sink_w_u64(sink, sl->drawable_id) &&
               kmst_sink_w_u32(sink, sl->state) &&
               kmst_sink_w_u32(sink, sl->generation);
          if (!ok) break;
          vk_texture_t *stex = (sl->state == KMTL_SWAP_SLOT_ACQUIRED)
                                   ? find_texture(w, sl->tex_handle, sf->client_id)
                                   : NULL;
          if (stex && stex->backing) {
            ok = ckpt_emit_tex_pixels(w, sink, stex->backing, &stex->desc, out_gpu_fatal);
          } else {
            ok = kmst_sink_w_u32(sink, 0u);
          }
        }
        cnt++;
      }
    }
    if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_SURFACES, cnt, sh_off, sp_off, &sec_count);
  } else {
    ok = false;
  }

  /* KMST_SEC_EVENTS (15): Shared timeline events */
  if (ok && kmst_sink_sec_begin(sink, KMST_SEC_EVENTS, &sh_off, &sp_off)) {
    uint32_t cnt = 0u;
    for (size_t i = 0u; i < w->events_cap && ok; i++) {
      const vk_shared_event_t *ev = &w->events[i];
      if (!ev->active) continue;
      ok = kmst_sink_w_u64(sink, ev->handle) &&
           kmst_sink_w_u32(sink, ev->client_id) &&
           kmst_sink_w_u64(sink, ev->signaled_value);
      cnt++;
    }
    if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_EVENTS, cnt, sh_off, sp_off, &sec_count);
  } else {
    ok = false;
  }

  /* KMST_SEC_DISPLAY (16): Active display geometry & present sequence counter */
  if (ok && kmst_sink_sec_begin(sink, KMST_SEC_DISPLAY, &sh_off, &sp_off)) {
    uint32_t has_disp = (w->display.enabled || w->kms.enabled) ? 1u : 0u;
    uint32_t bw = w->kms.enabled && w->kms.width
                      ? w->kms.width
                      : (w->display.enabled && w->display.default_width ? w->display.default_width
                                                                        : KMTL_DISP_DEF_W);
    uint32_t bh = w->kms.enabled && w->kms.height
                      ? w->kms.height
                      : (w->display.enabled && w->display.default_height ? w->display.default_height
                                                                         : KMTL_DISP_DEF_H);
    uint64_t present_val = w->display.published_seq;
    ok = kmst_sink_w_u32(sink, has_disp) &&
         kmst_sink_w_u32(sink, bw) &&
         kmst_sink_w_u32(sink, bh) &&
         kmst_sink_w_u32(sink, bw) &&
         kmst_sink_w_u32(sink, bh) &&
         kmst_sink_w_u32(sink, 1000u) &&
         kmst_sink_w_u64(sink, present_val) &&
         kmst_sink_sec_end(sink, KMST_SEC_DISPLAY, 1u, sh_off, sp_off, &sec_count);
  } else {
    ok = false;
  }

  /* KMST_SEC_IOSURFACES (17) + KMST_SEC_IOSURF_GRANTS (106): Cross-process IOSurface registry */
  if (ok && w->iosurfaces.initialized && w->iosurfaces.count > 0u) {
    uint32_t live_entries = 0u;
    ok = kmst_sink_sec_begin(sink, KMST_SEC_IOSURFACES, &sh_off, &sp_off);
    for (size_t i = 0u; i < w->iosurfaces.count && ok; i++) {
      const kido_vk_iosurf_entry_t *ent = &w->iosurfaces.entries[i];
      if (!ent->backing || ent->holder_count == 0u) continue;
      uint64_t canon_h = 0ULL;
      (void)rst_pair_map_find(&canon_tex_by_bk, (uint64_t)(uintptr_t)ent->backing, 0ULL, &canon_h);
      uint32_t live_hcnt = 0u;
      for (size_t j = 0u; j < ent->holder_count; j++) {
        vk_texture_t *ht = find_texture(w, ent->holders[j].handle, ent->holders[j].client_id);
        if (ht && ht->backing == ent->backing) {
          live_hcnt++;
          if (canon_h == 0ULL) canon_h = ent->holders[j].handle;
        }
      }
      if (canon_h == 0ULL || live_hcnt == 0u) continue;
      ok = kmst_sink_write(sink, ent->token, KMTL_IOSURFACE_TOKEN_LEN) &&
           kmst_sink_w_u64(sink, canon_h) &&
           kmst_sink_w_u32(sink, ent->meta.bytes_per_row) &&
           kmst_sink_w_u32(sink, ent->meta.flags) &&
           kmst_sink_w_u32(sink, live_hcnt);
      for (size_t j = 0u; j < ent->holder_count && ok; j++) {
        vk_texture_t *ht = find_texture(w, ent->holders[j].handle, ent->holders[j].client_id);
        if (!ht || ht->backing != ent->backing) continue;
        ok = kmst_sink_w_u64(sink, ent->holders[j].handle) &&
             kmst_sink_w_u32(sink, ent->holders[j].client_id);
      }
      live_entries++;
    }
    if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_IOSURFACES, live_entries, sh_off, sp_off, &sec_count);
    if (ok && live_entries > 0u) {
      uint32_t g_entries = 0u;
      ok = kmst_sink_sec_begin(sink, KMST_SEC_IOSURF_GRANTS, &sh_off, &sp_off);
      for (size_t i = 0u; i < w->iosurfaces.count && ok; i++) {
        const kido_vk_iosurf_entry_t *ent = &w->iosurfaces.entries[i];
        if (!ent->backing || ent->holder_count == 0u) continue;
        uint64_t canon_h = 0ULL;
        (void)rst_pair_map_find(&canon_tex_by_bk, (uint64_t)(uintptr_t)ent->backing, 0ULL, &canon_h);
        uint32_t live_hcnt = 0u;
        for (size_t j = 0u; j < ent->holder_count; j++) {
          vk_texture_t *ht = find_texture(w, ent->holders[j].handle, ent->holders[j].client_id);
          if (ht && ht->backing == ent->backing) {
            live_hcnt++;
            if (canon_h == 0ULL) canon_h = ent->holders[j].handle;
          }
        }
        if (canon_h == 0ULL || live_hcnt == 0u) continue;
        uint32_t lc = ent->meta.level_count ? ent->meta.level_count
                                            : (ent->meta.mip_levels ? ent->meta.mip_levels : 1u);
        uint32_t sc = ent->meta.slice_count ? ent->meta.slice_count
                                            : (ent->meta.array_length ? ent->meta.array_length : 1u);
        ok = kmst_sink_write(sink, ent->token, KMTL_IOSURFACE_TOKEN_LEN) &&
             kmst_sink_w_u32(sink, ent->meta.usage) &&
             kmst_sink_w_u32(sink, ent->meta.pixel_format) &&
             kmst_sink_w_u32(sink, ent->meta.texture_type) &&
             kmst_sink_w_u32(sink, ent->meta.width) &&
             kmst_sink_w_u32(sink, ent->meta.height) &&
             kmst_sink_w_u32(sink, ent->meta.depth) &&
             kmst_sink_w_u32(sink, ent->meta.mip_levels) &&
             kmst_sink_w_u32(sink, ent->meta.array_length) &&
             kmst_sink_w_u32(sink, ent->meta.base_level) &&
             kmst_sink_w_u32(sink, lc) &&
             kmst_sink_w_u32(sink, ent->meta.base_slice) &&
             kmst_sink_w_u32(sink, sc);
        g_entries++;
      }
      if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_IOSURF_GRANTS, g_entries, sh_off, sp_off, &sec_count);
    }
  }

  /* KMST_SEC_VK_SLOT_NEXT */
  if (ok && kmst_sink_sec_begin(sink, KMST_SEC_VK_SLOT_NEXT, &sh_off, &sp_off)) {
    ok = kmst_sink_w_u32(sink, slot_id) && kmst_sink_w_u64(sink, w->next_handle);
    if (ok) ok = kmst_sink_sec_end(sink, KMST_SEC_VK_SLOT_NEXT, 1u, sh_off, sp_off, &sec_count);
  } else {
    ok = false;
  }

  rst_pair_map_free(&canon_tex_by_bk);
  rst_sha_map_free(&lset.map);
  rst_sha_map_free(&fset.map);
  free(lset.items);
  free(fset.items);

  if (!ok || sink->err || sink->pos < hdr_base + sizeof(hdr)) {
    return false;
  }
  hdr.section_count = sec_count;
  return kmst_sink_patch(sink, hdr_base, &hdr, sizeof(hdr)) && kmst_sink_flush(sink);
}

bool handle_vmm_checkpoint(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  bool keep_alive = false;
  if (!ckpt_quiesce_worker(w, req, out_cap, &keep_alive)) {
    return keep_alive;
  }
  for (size_t i = 0; i < w->accel_structs_cap; i++) {
    if (w->accel_structs[i].active) {
      return send_err(w->sock_fd, KMTL_ERR_UNSUPP,
                      "live checkpoint unsupported while acceleration structures are active",
                      out_cap);
    }
  }
  for (size_t i = 0; i < w->buffers_cap; i++) {
    if (w->buffers[i].active && !w->buffers[i].pending_destroy &&
        vk_buf_is_guest_dmabuf(&w->buffers[i])) {
      return send_err(w->sock_fd, KMTL_ERR_BUSY,
                      "live checkpoint unsupported while guest-dmabuf zero-copy buffers are active",
                      out_cap);
    }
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

bool handle_vmm_checkpoint_fd(worker_t *w,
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
  for (size_t i = 0; i < w->accel_structs_cap; i++) {
    if (w->accel_structs[i].active) {
      close(fd);
      *passed_fd = -1;
      return send_err(w->sock_fd, KMTL_ERR_UNSUPP,
                      "live checkpoint unsupported while acceleration structures are active",
                      out_cap);
    }
  }
  for (size_t i = 0; i < w->buffers_cap; i++) {
    if (w->buffers[i].active && !w->buffers[i].pending_destroy &&
        vk_buf_is_guest_dmabuf(&w->buffers[i])) {
      close(fd);
      *passed_fd = -1;
      return send_err(w->sock_fd, KMTL_ERR_BUSY,
                      "live checkpoint unsupported while guest-dmabuf zero-copy buffers are active",
                      out_cap);
    }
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

