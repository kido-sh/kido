/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_commit_internal.h"

#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
static bool record_blit_a8_b2t_gpu(vk_commit_ctx_t *ctx,
                                   size_t bidx,
                                   size_t tidx,
                                   const struct kmtl_cmd_blit_buf_tex *c,
                                   VkImageAspectFlags aspect,
                                   uint32_t abs_mip,
                                   uint32_t abs_slice,
                                   uint64_t bpr,
                                   uint64_t bpi) {
  worker_t *w = ctx->w;
  vk_cmd_slot_t *slot = ctx->slot;
  VkCommandBuffer cmd_buf = ctx->cmd_buf;
  vk_buffer_t *buf = &w->buffers[bidx];
  vk_texture_t *tex = &w->textures[tidx];

  uint64_t src_row_bytes = (uint64_t)c->w;
  uint64_t dst_row_bytes = (uint64_t)c->w * 4ULL;
  uint64_t src_align = w->staging_align ? w->staging_align : 16ULL;
  uint64_t dst_align = src_align;
  uint64_t max_ssbo = w->props.limits.maxStorageBufferRange;
  uint64_t max_wg_x = w->props.limits.maxComputeWorkGroupCount[0];
  uint64_t max_wg_y = w->props.limits.maxComputeWorkGroupCount[1];
  uint64_t max_wg_z = w->props.limits.maxComputeWorkGroupCount[2];
  uint64_t src_lim = (max_ssbo < (uint64_t)UINT32_MAX) ? max_ssbo : (uint64_t)UINT32_MAX;

  bool can_gpu_a8 =
      w->has_sync2 && w->pfn_cmd_pipeline_barrier2 != NULL &&
      c->w > 0u && c->h > 0u && c->d > 0u &&
      c->buf_offset <= buf->aligned_len &&
      (buf->aligned_len % 4ULL) == 0ULL && (src_align % 4ULL) == 0ULL &&
      bpr <= UINT32_MAX && bpi <= UINT32_MAX &&
      dst_row_bytes > 0ULL && dst_row_bytes <= w->slot_staging_bytes &&
      dst_row_bytes <= max_ssbo &&
      ((uint64_t)c->w + 7ULL) / 8ULL <= max_wg_x &&
      src_lim >= src_align + src_row_bytes + 4ULL &&
      worker_ensure_a8_b2t_pipeline(w);
  if (!can_gpu_a8) return false;

  if (!slot_ensure_staging(w, slot)) {
    ctx->bad = true;
    ctx->bad_status = KMTL_ERR_NOMEM;
    ctx->gpu_fatal = ctx->did_intermediate_flush;
    ctx->bad_reason = "A8Unorm GPU blit staging allocation failed";
    return true;
  }
  if (backing_region_covers_full_mip(tex->backing, abs_mip, c->ox, c->oy, c->oz, c->w, c->h,
                                     c->d, abs_slice, 1u, aspect)) {
    tex->backing->needs_clear_mip_mask &= ~(1u << abs_mip);
  } else if (!cmd_ensure_backing_cleared(w, cmd_buf, tex->backing, abs_mip, 1u, slot)) {
    ctx->bad = true;
    ctx->gpu_fatal = ctx->did_intermediate_flush || w->aux_gpu_fault;
    ctx->bad_reason = "deferred texture clear failed before A8Unorm GPU blit";
    return true;
  }

  uint64_t max_src_rows =
      (bpr > 0ULL) ? (((src_lim - 4ULL - src_align - src_row_bytes) / bpr) + 1ULL)
                   : (uint64_t)c->h;
  uint64_t max_wg_rows =
      (max_wg_y > UINT64_MAX / 8ULL) ? UINT64_MAX : (max_wg_y * 8ULL);
  bool need_buf_barrier = true;
  bool need_img_barrier = true;
  bool pipe_bound = false;

  for (uint32_t z = 0u; z < c->d && !ctx->bad; ) {
    uint64_t z_off = c->buf_offset + (uint64_t)z * bpi;
    uint32_t slices_done = 1u;
    for (uint32_t y = 0u; y < c->h && !ctx->bad; ) {
      uint64_t off = align_up(ctx->staging_cursor, dst_align);
      uint64_t avail_stg =
          (off < w->slot_staging_bytes) ? (w->slot_staging_bytes - off) : 0ULL;
      uint64_t dst_cap = (avail_stg < max_ssbo) ? avail_stg : max_ssbo;
      uint64_t max_rows = dst_cap / dst_row_bytes;
      if (max_rows == 0ULL) {
        if (!ctx->any_gpu_cmd) {
          ctx->staging_cursor = 0ULL;
          kido_vk_align_cache_reset(&slot->align_cache);
          sb_cache_reset(&ctx->sb_cache);
          ctx->bound_bytes_cached_mask = 0u;
          ctx->bound_bytes_ro_mask = 0u;
        } else if (!vk_commit_flush_chunk_async(ctx)) {
          ctx->bad = true;
          ctx->gpu_fatal = true;
          ctx->bad_reason = "A8Unorm GPU blit staging flush failed";
          break;
        } else {
          slot = ctx->slot;
          cmd_buf = ctx->cmd_buf;
          buf = &w->buffers[bidx];
          tex = &w->textures[tidx];
          if (!slot_ensure_staging(w, slot)) {
            ctx->bad = true;
            ctx->bad_status = KMTL_ERR_NOMEM;
            ctx->gpu_fatal = true;
            ctx->bad_reason = "A8Unorm GPU blit staging allocation failed after flush";
            break;
          }
          need_buf_barrier = true;
          need_img_barrier = true;
          pipe_bound = false;
        }
        off = align_up(ctx->staging_cursor, dst_align);
        avail_stg = (off < w->slot_staging_bytes) ? (w->slot_staging_bytes - off) : 0ULL;
        dst_cap = (avail_stg < max_ssbo) ? avail_stg : max_ssbo;
        max_rows = dst_cap / dst_row_bytes;
        if (max_rows == 0ULL) {
          ctx->bad = true;
          ctx->gpu_fatal = ctx->did_intermediate_flush;
          ctx->bad_reason = "A8Unorm GPU blit staging exhausted";
          break;
        }
      }
      uint32_t nrows = c->h - y;
      if ((uint64_t)nrows > max_rows) nrows = (uint32_t)max_rows;
      if ((uint64_t)nrows > max_src_rows) nrows = (uint32_t)max_src_rows;
      if ((uint64_t)nrows > max_wg_rows) nrows = (uint32_t)max_wg_rows;
      uint32_t nd = 1u;
      if (z == 0u && y == 0u && c->d > 1u && nrows == c->h &&
          (uint64_t)c->d <= max_wg_z &&
          (uint64_t)c->h <= dst_cap / dst_row_bytes / (uint64_t)c->d &&
          (bpi == 0ULL || (uint64_t)(c->d - 1u) <= (src_lim - 4ULL - src_align) / bpi)) {
        uint64_t span_3d = (uint64_t)(c->d - 1u) * bpi +
                           (c->h > 1u ? (uint64_t)(c->h - 1u) * bpr : 0ULL) +
                           src_row_bytes;
        if (span_3d <= src_lim - 4ULL - src_align) {
          nd = c->d;
          slices_done = c->d;
        }
      }
      uint64_t batch_off = z_off + (uint64_t)y * bpr;
      uint64_t xfer_span =
          (nd > 1u ? (uint64_t)(nd - 1u) * bpi : 0ULL) +
          (nrows > 1u ? (uint64_t)(nrows - 1u) * bpr : 0ULL) + src_row_bytes;
      if (batch_off > buf->aligned_len || xfer_span > buf->aligned_len - batch_off) {
        ctx->bad = true;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        ctx->bad_reason = "A8Unorm GPU blit source bounds overflow";
        break;
      }
      uint64_t src_base = batch_off - (batch_off % src_align);
      uint64_t src_sub = batch_off - src_base;
      uint64_t src_range = align_up(src_sub + xfer_span, 4ULL);
      uint64_t slab_bytes = (uint64_t)nd * (uint64_t)nrows * dst_row_bytes;
      if (src_range == 0ULL || src_range > buf->aligned_len - src_base ||
          src_range > max_ssbo || src_sub + xfer_span > (uint64_t)UINT32_MAX) {
        ctx->bad = true;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        ctx->bad_reason = "A8Unorm GPU blit source range invalid";
        break;
      }
      if (need_buf_barrier) {
        vk_barrier_batch_t pre_bb;
        vk_barrier_batch_init(&pre_bb);
        vk_barrier_buf_access(w, cmd_buf, &pre_bb, buf,
                              VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT,
                              VK_ACCESS_2_SHADER_STORAGE_READ_BIT,
                              false, ctx->cur_enc_id, false);
        vk_barrier_batch_flush(w, cmd_buf, &pre_bb);
        need_buf_barrier = false;
      }
      if (!pipe_bound) {
        vkCmdBindPipeline(cmd_buf, VK_PIPELINE_BIND_POINT_COMPUTE, w->a8_b2t_pipe);
        pipe_bound = true;
      }
      VkDescriptorBufferInfo dbis[2] = {
          {buf->buffer, src_base, src_range},
          {slot->staging_buf, off, slab_bytes},
      };
      VkWriteDescriptorSet writes[2] = {
          {
              .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
              .dstBinding = 0u,
              .descriptorCount = 1u,
              .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
              .pBufferInfo = &dbis[0],
          },
          {
              .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
              .dstBinding = 1u,
              .descriptorCount = 1u,
              .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
              .pBufferInfo = &dbis[1],
          },
      };
      if (w->a8_b2t_is_push && w->pfn_cmd_push_descriptor_set != NULL) {
        w->pfn_cmd_push_descriptor_set(cmd_buf, VK_PIPELINE_BIND_POINT_COMPUTE,
                                       w->a8_b2t_pl, 0u, 2u, writes);
      } else {
        VkDescriptorSet dset = VK_NULL_HANDLE;
        if (!slot_alloc_desc_set(w, slot, w->a8_b2t_dsl, &dset)) {
          ctx->bad = true;
          ctx->gpu_fatal = ctx->did_intermediate_flush;
          ctx->bad_reason = "A8Unorm GPU blit descriptor allocation failed";
          break;
        }
        writes[0].dstSet = dset;
        writes[1].dstSet = dset;
        vkUpdateDescriptorSets(w->device, 2u, writes, 0u, NULL);
        vkCmdBindDescriptorSets(cmd_buf, VK_PIPELINE_BIND_POINT_COMPUTE, w->a8_b2t_pl,
                                0u, 1u, &dset, 0u, NULL);
      }
      uint32_t pc[8] = {
          (uint32_t)src_sub, (uint32_t)bpr, (uint32_t)bpi, 0u,
          c->w, nrows, nd, 0u,
      };
      vkCmdPushConstants(cmd_buf, w->a8_b2t_pl, VK_SHADER_STAGE_COMPUTE_BIT, 0u,
                         (uint32_t)sizeof(pc), pc);
      vkCmdDispatch(cmd_buf, (c->w + 7u) / 8u, (nrows + 7u) / 8u, nd);
      vk_barrier_batch_t post_bb;
      vk_barrier_batch_init(&post_bb);
      post_bb.buf[post_bb.n_buf++] = (VkBufferMemoryBarrier2){
          .sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER_2,
          .srcStageMask = VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT,
          .srcAccessMask = VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT,
          .dstStageMask = VK_PIPELINE_STAGE_2_COPY_BIT,
          .dstAccessMask = VK_ACCESS_2_TRANSFER_READ_BIT,
          .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .buffer = slot->staging_buf,
          .offset = off,
          .size = slab_bytes,
      };
      if (need_img_barrier) {
        vk_barrier_image_access(w, cmd_buf, &post_bb, tex->backing, abs_mip, 1u,
                                VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                                VK_PIPELINE_STAGE_2_COPY_BIT,
                                VK_ACCESS_2_TRANSFER_WRITE_BIT,
                                true, ctx->cur_enc_id, false);
        need_img_barrier = false;
      }
      vk_barrier_batch_flush(w, cmd_buf, &post_bb);
      VkBufferImageCopy breg = {
          .bufferOffset = off,
          .bufferRowLength = 0u,
          .bufferImageHeight = 0u,
          .imageSubresource = {
              .aspectMask = aspect,
              .mipLevel = abs_mip,
              .baseArrayLayer = abs_slice,
              .layerCount = 1u,
          },
          .imageOffset = {(int32_t)c->ox, (int32_t)(c->oy + y), (int32_t)(c->oz + z)},
          .imageExtent = {c->w, nrows, nd},
      };
      vkCmdCopyBufferToImage(cmd_buf, slot->staging_buf, tex->backing->image,
                             VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &breg);
      ctx->staging_cursor = off + slab_bytes;
      slot_note_staging_write(slot, ctx->staging_cursor);
      ctx->any_gpu_cmd = true;
      y += nrows;
    }
    z += slices_done;
  }
  comp_hw_invalidate(&ctx->comp_hw);
  comp_enc_mark_all_dirty(&ctx->comp);
  return true;
}
#endif

bool vk_cmd_record_blit(vk_commit_ctx_t *ctx,
                        const struct kmtl_cmd_hdr *hdr,
                        const uint8_t *rec) {
  worker_t *w = ctx->w;
  const struct kmtl_req_hdr *req = ctx->req;
  vk_cmd_slot_t *slot = ctx->slot;
  VkCommandBuffer cmd_buf = ctx->cmd_buf;

  switch (hdr->op) {
  case KMTL_CMD_BEGIN_BLIT:
    ctx->cur_enc_id++;
    return true;

  case KMTL_CMD_BLIT_COPY_BUFFER: {
    struct kmtl_cmd_blit_copy c;
    memcpy(&c, rec, sizeof(c));
    if (c.size > 0) {
      ptrdiff_t sidx = find_buffer_idx(w, c.src_handle, req->client_id);
      ptrdiff_t didx = find_buffer_idx(w, c.dst_handle, req->client_id);
      vk_barrier_batch_t bb;
      vk_barrier_batch_init(&bb);
      if (sidx == didx) {
        vk_barrier_buf_access(w, cmd_buf, &bb, &w->buffers[sidx],
                              VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                              VK_ACCESS_2_TRANSFER_READ_BIT | VK_ACCESS_2_TRANSFER_WRITE_BIT,
                              true, ctx->cur_enc_id, false);
      } else {
        vk_barrier_buf_access(w, cmd_buf, &bb, &w->buffers[sidx],
                              VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                              VK_ACCESS_2_TRANSFER_READ_BIT,
                              false, ctx->cur_enc_id, false);
        vk_barrier_buf_access(w, cmd_buf, &bb, &w->buffers[didx],
                              VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                              VK_ACCESS_2_TRANSFER_WRITE_BIT,
                              true, ctx->cur_enc_id, false);
      }
      vk_barrier_batch_flush(w, cmd_buf, &bb);
      VkBufferCopy region = {.srcOffset = c.src_offset, .dstOffset = c.dst_offset, .size = c.size};
      vkCmdCopyBuffer(cmd_buf, w->buffers[sidx].buffer, w->buffers[didx].buffer, 1, &region);
      kido_vk_align_cache_invalidate_handle(&slot->align_cache, c.dst_handle);
      ctx->any_gpu_cmd = true;
    }
    return true;
  }

  case KMTL_CMD_BLIT_FILL_BUFFER: {
    struct kmtl_cmd_blit_fill c;
    memcpy(&c, rec, sizeof(c));
    if (c.size > 0) {
      ptrdiff_t didx = find_buffer_idx(w, c.dst_handle, req->client_id);
      if ((c.hdr.flags & KMTL_BLIT_FILL_FLAG_VRAM_ZEROIZE) != 0u &&
          vk_buf_is_guest_dmabuf(&w->buffers[didx])) {
        return true;
      }
      kido_vk_align_cache_invalidate_handle(&slot->align_cache, c.dst_handle);
      if ((c.offset & 3ULL) == 0 && (c.size & 3ULL) == 0) {
        vk_barrier_batch_t bb;
        vk_barrier_batch_init(&bb);
        vk_barrier_buf_access(w, cmd_buf, &bb, &w->buffers[didx],
                              VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                              VK_ACCESS_2_TRANSFER_WRITE_BIT,
                              true, ctx->cur_enc_id, false);
        vk_barrier_batch_flush(w, cmd_buf, &bb);
        uint32_t v32 = (uint32_t)c.value * 0x01010101u;
        vkCmdFillBuffer(cmd_buf, w->buffers[didx].buffer, c.offset, c.size, v32);
        ctx->any_gpu_cmd = true;
      } else {
        if (!slot_ensure_staging(w, slot)) {
          ctx->bad = true;
          ctx->bad_status = KMTL_ERR_NOMEM;
          ctx->gpu_fatal = ctx->did_intermediate_flush;
          ctx->bad_reason = "failed to allocate slot staging buffer";
          return true;
        }
        vk_barrier_batch_t bb;
        vk_barrier_batch_init(&bb);
        vk_barrier_buf_access(w, cmd_buf, &bb, &w->buffers[didx],
                              VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                              VK_ACCESS_2_TRANSFER_WRITE_BIT,
                              true, ctx->cur_enc_id, false);
        vk_barrier_batch_flush(w, cmd_buf, &bb);
        uint64_t remaining = c.size;
        uint64_t dst_off = c.offset;
        while (remaining > 0) {
          uint64_t off = align_up(ctx->staging_cursor, 4);
          if (off >= w->slot_staging_bytes) {
            if (!ctx->any_gpu_cmd) {
              ctx->staging_cursor = 0;
              kido_vk_align_cache_reset(&slot->align_cache);
              sb_cache_reset(&ctx->sb_cache);
              ctx->bound_bytes_cached_mask = 0u;
              ctx->bound_bytes_ro_mask = 0u;
            } else if (!vk_commit_flush_chunk(ctx)) {
              ctx->bad = true;
              ctx->gpu_fatal = true;
              ctx->bad_reason = "intermediate command buffer chunk flush failed";
              break;
            }
            vk_barrier_batch_t rbb;
            vk_barrier_batch_init(&rbb);
            vk_barrier_buf_access(w, cmd_buf, &rbb, &w->buffers[didx],
                                  VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                                  VK_ACCESS_2_TRANSFER_WRITE_BIT,
                                  true, ctx->cur_enc_id, false);
            vk_barrier_batch_flush(w, cmd_buf, &rbb);
            off = align_up(ctx->staging_cursor, 4);
            if (off >= w->slot_staging_bytes) {
              ctx->bad = true;
              ctx->gpu_fatal = ctx->did_intermediate_flush;
              ctx->bad_reason = "staging full for unaligned fill";
              break;
            }
          }
          uint64_t chunk = w->slot_staging_bytes - off;
          if (chunk > remaining) chunk = remaining;
          memset(slot->staging_ptr + off, c.value, (size_t)chunk);
          VkBufferCopy r = {.srcOffset = off, .dstOffset = dst_off, .size = chunk};
          vkCmdCopyBuffer(cmd_buf, slot->staging_buf, w->buffers[didx].buffer, 1, &r);
          ctx->staging_cursor = off + chunk;
          slot_note_staging_write(slot, ctx->staging_cursor);
          dst_off += chunk;
          remaining -= chunk;
          ctx->any_gpu_cmd = true;
        }
      }
    }
    return true;
  }

  case KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE:
  case KMTL_CMD_BLIT_COPY_TEXTURE_TO_BUFFER: {
    struct kmtl_cmd_blit_buf_tex c;
    memcpy(&c, rec, sizeof(c));
    ptrdiff_t bidx = find_buffer_idx(w, c.buf_handle, req->client_id);
    ptrdiff_t tidx = find_texture_idx(w, c.tex_handle, req->client_id);
    vk_buffer_t *buf = &w->buffers[bidx];
    vk_texture_t *tex = &w->textures[tidx];
    uint32_t row_len = 0, img_h = 0;
    (void)validate_blit_buf_tex_cmd(buf, tex, &c, &row_len, &img_h);
    VkImageAspectFlags aspect = tex->pixfmt.aspect_mask;
    if (tex->pixfmt.is_depth && tex->pixfmt.is_stencil) {
      aspect = (c.options & 2u) ? VK_IMAGE_ASPECT_STENCIL_BIT : VK_IMAGE_ASPECT_DEPTH_BIT;
    }
    uint32_t abs_mip = tex->base_level + c.level;
    uint32_t abs_slice = (tex->mtl_texture_type == 7u) ? 0u : (tex->base_slice + c.slice);
    bool is_b2t = (hdr->op == KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE);
    if (tex->sw_astc_mtl_fmt != 0u && tex->backing->astc_shadow != NULL) {
      /* Software ASTC buffer<->texture blit backed by compact compressed shadow store. */
      kido_vk_pixfmt_t astc_pf;
      if (!kido_vk_map_pixel_format(tex->sw_astc_mtl_fmt, false, &astc_pf)) {
        ctx->bad = true;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        ctx->bad_reason = "invalid software ASTC format in blit";
        return true;
      }
      uint64_t bw = ((uint64_t)c.w + astc_pf.block_w - 1ULL) / astc_pf.block_w;
      uint64_t bh = ((uint64_t)c.h + astc_pf.block_h - 1ULL) / astc_pf.block_h;
      uint64_t min_row = bw * 16ULL;
      uint64_t bpr = c.bytes_per_row ? c.bytes_per_row : min_row;
      uint64_t bpi = c.bytes_per_image ? c.bytes_per_image : (bpr * bh);
      uint64_t span = (c.d > 1u ? (uint64_t)(c.d - 1u) * bpi : 0ULL) +
                      (bh > 1u ? (bh - 1ULL) * bpr : 0ULL) + min_row;
      if (c.buf_offset > buf->aligned_len || span > buf->aligned_len - c.buf_offset) {
        ctx->bad = true;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        ctx->bad_reason = "software ASTC blit bounds overflow";
        return true;
      }
      if (ctx->any_gpu_cmd || buf->gpu_dirty) {
        if (!vk_commit_flush_chunk(ctx)) {
          ctx->bad = true;
          ctx->gpu_fatal = true;
          ctx->bad_reason = "software ASTC blit pre-flush failed";
          return true;
        }
      }
      if (buf->inflight_refs > 0u || tex->inflight_refs > 0u) {
        if (!drain_all_inflight(w)) {
          ctx->bad = true;
          ctx->gpu_fatal = true;
          ctx->bad_reason = "software ASTC blit drain failed";
          return true;
        }
        buf = &w->buffers[bidx];
        tex = &w->textures[tidx];
      }

      if (is_b2t) {
        const uint8_t *src_base = buf_cpu_read_ptr(w, buf);
        uint8_t *priv_tmp = NULL;
        if (!src_base) {
          if (!vk_buf_needs_staging_host_access(buf) || span > KIDO_ASTC_MAX_SHADOW_BYTES) {
            ctx->bad = true;
            ctx->gpu_fatal = ctx->did_intermediate_flush;
            ctx->bad_reason = "software ASTC blit source buffer unavailable";
            return true;
          }
          priv_tmp = (uint8_t *)malloc((size_t)(span ? span : 1ULL));
          if (!priv_tmp) {
            ctx->bad = true;
            ctx->bad_status = KMTL_ERR_NOMEM;
            ctx->gpu_fatal = ctx->did_intermediate_flush;
            ctx->bad_reason = "host OOM reading private buffer for ASTC blit";
            return true;
          }
          bool aux_fatal = false;
          if (!vk_aux_readback_buffer_slice(w, buf->buffer, c.buf_offset, priv_tmp, span,
                                            &aux_fatal)) {
            free(priv_tmp);
            ctx->bad = true;
            ctx->gpu_fatal = aux_fatal || ctx->did_intermediate_flush;
            ctx->bad_reason = "GPU readback failed for private ASTC blit";
            return true;
          }
        }
#if defined(__aarch64__)
        if (!priv_tmp && !buf->mapped && !w->profile.dma_coherent) {
          arm64_flush_poc_parallel(w, src_base + c.buf_offset, (size_t)span, true);
        }
#else
        if (!priv_tmp && buf->is_dmabuf) {
          dmabuf_sync(buf->dmabuf_fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
        }
#endif
        const uint8_t *astc_src = priv_tmp ? priv_tmp : (src_base + c.buf_offset);
        uint64_t max_sh = vk_astc_shadow_budget_cap(w, tex->backing->astc_shadow);
        uint64_t delta = 0ULL;
        bool wok = kido_astc_shadow_write_region(
            tex->backing->astc_shadow, abs_slice, abs_mip, c.ox, c.oy, c.oz, c.w, c.h, c.d,
            astc_src, (size_t)span, bpr, bpi, max_sh, &delta);
#if !defined(__aarch64__)
        if (!priv_tmp && buf->is_dmabuf) {
          dmabuf_sync(buf->dmabuf_fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
        }
#endif
        free(priv_tmp);
        if (!wok) {
          ctx->bad = true;
          ctx->bad_status = KMTL_ERR_NOMEM;
          ctx->gpu_fatal = ctx->did_intermediate_flush;
          ctx->bad_reason = "software ASTC shadow write failed during blit";
          return true;
        }
        w->tex_vram_bytes += delta;
        bool was_dirty = false;
        (void)kido_astc_shadow_get_subimg(tex->backing->astc_shadow, abs_slice, abs_mip, NULL, NULL,
                                          NULL, &was_dirty);
        bool gpu_fatal = false;
        bool sync_ok = false;
        if (was_dirty) {
          uint32_t mw = 0u, mh = 0u, md = 0u;
          if (kido_astc_shadow_subimg_dims(tex->backing->astc_shadow, abs_mip, &mw, &mh, &md, NULL,
                                           NULL, NULL)) {
            sync_ok = vk_tex_sync_astc_subrect(w, tex->backing, abs_slice, abs_mip, 0u, 0u, 0u,
                                               mw, mh, md, &gpu_fatal);
          }
        } else {
          sync_ok = vk_tex_sync_astc_subrect(w, tex->backing, abs_slice, abs_mip, c.ox, c.oy, c.oz,
                                             c.w, c.h, c.d, &gpu_fatal);
        }
        if (!sync_ok) {
          (void)kido_astc_shadow_set_subimg_dirty(tex->backing->astc_shadow, abs_slice, abs_mip,
                                                  true);
          ctx->bad = true;
          ctx->gpu_fatal = gpu_fatal || ctx->did_intermediate_flush;
          ctx->bad_reason = "software ASTC GPU sync failed during blit";
          return true;
        }
        if (was_dirty) {
          (void)kido_astc_shadow_set_subimg_dirty(tex->backing->astc_shadow, abs_slice, abs_mip,
                                                  false);
        }
        ctx->did_intermediate_flush = true;
        slot_sync_tex_layout_snapshot(w, ctx->slot, (size_t)tidx);
        return true;
      }

      /* Texture-to-buffer on software ASTC: copy original compressed ASTC blocks from shadow. */
      uint8_t *dst_base =
          vk_buf_needs_staging_host_access(buf)
              ? NULL
              : (buf->mapped ? (uint8_t *)buf->mapped
                             : ((w->shm_base && buf->shm_offset != KMTL_SHM_OFFSET_NONE)
                                    ? (w->shm_base + buf->shm_offset)
                                    : NULL));
      if (dst_base) {
#if defined(__aarch64__)
        if (!buf->mapped && !w->profile.dma_coherent) {
          arm64_flush_poc_parallel(w, dst_base + c.buf_offset, (size_t)span, true);
        }
#else
        if (buf->is_dmabuf) {
          dmabuf_sync(buf->dmabuf_fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
        }
#endif
        bool rok = kido_astc_shadow_read_region(
            tex->backing->astc_shadow, abs_slice, abs_mip, c.ox, c.oy, c.oz, c.w, c.h, c.d,
            dst_base + c.buf_offset, (size_t)span, bpr, bpi);
#if defined(__aarch64__)
        if (!buf->mapped && !w->profile.dma_coherent) {
          arm64_flush_poc_parallel(w, dst_base + c.buf_offset, (size_t)span, false);
        }
#else
        if (buf->is_dmabuf) {
          dmabuf_sync(buf->dmabuf_fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
        }
#endif
        if (!rok) {
          ctx->bad = true;
          ctx->gpu_fatal = ctx->did_intermediate_flush;
          ctx->bad_reason = "software ASTC shadow readback failed during blit";
          return true;
        }
        /* Mirror populated ASTC rows to BAR4 SHM when using a host-visible staging VkBuffer so
         * no-op commits expose the readback immediately without clobbering destination padding. */
        if (buf->mapped && !buf->is_dmabuf && !buf->is_host_ptr && w->shm_base &&
            buf->shm_offset != KMTL_SHM_OFFSET_NONE &&
            c.buf_offset <= buf->shm_len && span <= buf->shm_len - c.buf_offset) {
          for (uint32_t z = 0u; z < c.d; z++) {
            for (uint64_t y = 0ULL; y < bh; y++) {
              uint64_t row_off = c.buf_offset + (uint64_t)z * bpi + y * bpr;
              memcpy(w->shm_base + buf->shm_offset + row_off,
                     (const uint8_t *)buf->mapped + row_off, (size_t)min_row);
            }
          }
        }
      } else if (vk_buf_needs_staging_host_access(buf) && w->xfer_staging_ptr &&
                 w->slot_staging_bytes > 0ULL && span <= KIDO_ASTC_MAX_SHADOW_BYTES) {
        bool is_tight = (bpr == min_row) && (c.d == 1u || bpi == bpr * bh);
        uint64_t tight_total = min_row * bh * (uint64_t)c.d;
        uint8_t *tmp = (uint8_t *)calloc(1u, (size_t)(tight_total ? tight_total : 1ULL));
        if (!tmp) {
          ctx->bad = true;
          ctx->bad_status = KMTL_ERR_NOMEM;
          ctx->gpu_fatal = ctx->did_intermediate_flush;
          ctx->bad_reason = "host OOM for private ASTC texture-to-buffer blit";
          return true;
        }
        bool rok = kido_astc_shadow_read_region(
            tex->backing->astc_shadow, abs_slice, abs_mip, c.ox, c.oy, c.oz, c.w, c.h, c.d,
            tmp, (size_t)tight_total, min_row, min_row * bh);
        if (rok && is_tight) {
          uint64_t done = 0ULL;
          while (done < tight_total && rok) {
            uint64_t chunk = tight_total - done;
            if (chunk > w->slot_staging_bytes) chunk = w->slot_staging_bytes;
            memcpy(w->xfer_staging_ptr, tmp + done, (size_t)chunk);
            bool aux_fatal = false;
            rok = vk_aux_xfer_buffer(w, buf->buffer, c.buf_offset + done, w->xfer_staging_buf,
                                     chunk, true, &aux_fatal);
            memset(w->xfer_staging_ptr, 0, (size_t)chunk);
            if (!rok && aux_fatal) ctx->gpu_fatal = true;
            done += chunk;
          }
        } else if (rok && bpr == min_row) {
          /* Rows contiguous within each slice; copy one slice at a time preserving inter-slice padding. */
          uint64_t slice_bytes = min_row * bh;
          for (uint32_t z = 0u; z < c.d && rok; z++) {
            uint64_t src_off = (uint64_t)z * slice_bytes;
            uint64_t dst_off = c.buf_offset + (uint64_t)z * bpi;
            uint64_t done = 0ULL;
            while (done < slice_bytes && rok) {
              uint64_t chunk = slice_bytes - done;
              if (chunk > w->slot_staging_bytes) chunk = w->slot_staging_bytes;
              memcpy(w->xfer_staging_ptr, tmp + src_off + done, (size_t)chunk);
              bool aux_fatal = false;
              rok = vk_aux_xfer_buffer(w, buf->buffer, dst_off + done, w->xfer_staging_buf,
                                       chunk, true, &aux_fatal);
              memset(w->xfer_staging_ptr, 0, (size_t)chunk);
              if (!rok && aux_fatal) ctx->gpu_fatal = true;
              done += chunk;
            }
          }
        } else if (rok) {
          /* Padded stride: transfer each populated row so existing destination padding stays intact. */
          for (uint32_t z = 0u; z < c.d && rok; z++) {
            for (uint64_t y = 0ULL; y < bh && rok; y++) {
              uint64_t src_off = ((uint64_t)z * bh + y) * min_row;
              uint64_t dst_off = c.buf_offset + (uint64_t)z * bpi + y * bpr;
              uint64_t done = 0ULL;
              while (done < min_row && rok) {
                uint64_t chunk = min_row - done;
                if (chunk > w->slot_staging_bytes) chunk = w->slot_staging_bytes;
                memcpy(w->xfer_staging_ptr, tmp + src_off + done, (size_t)chunk);
                bool aux_fatal = false;
                rok = vk_aux_xfer_buffer(w, buf->buffer, dst_off + done, w->xfer_staging_buf,
                                         chunk, true, &aux_fatal);
                memset(w->xfer_staging_ptr, 0, (size_t)chunk);
                if (!rok && aux_fatal) ctx->gpu_fatal = true;
                done += chunk;
              }
            }
          }
        }
        free(tmp);
        if (!rok) {
          ctx->bad = true;
          ctx->gpu_fatal = ctx->gpu_fatal || ctx->did_intermediate_flush;
          ctx->bad_reason = "private buffer upload failed during ASTC texture-to-buffer blit";
          return true;
        }
      } else {
        ctx->bad = true;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        ctx->bad_reason = "software ASTC texture-to-buffer destination unavailable";
        return true;
      }
      vk_buf_bump_write_gen(buf);
      kido_vk_align_cache_invalidate_handle(&slot->align_cache, c.buf_handle);
      return true;
    }
    if (is_b2t && tex->sw_bc_mtl_fmt != 0u) {
      /* Software-decoded BC buffer-to-texture copy: wait for any prior GPU writes to buf,
         decode BC blocks into slot staging buffer in bounded row slabs, and copy to image. */
      bool did_sync_here = false;
      (void)did_sync_here;
      if (buf->inflight_write_refs > 0u) {
        if (!drain_all_inflight(w)) {
          ctx->bad = true;
          ctx->gpu_fatal = true;
          ctx->bad_reason = "software BC blit buffer drain failed";
          return true;
        }
        buf = &w->buffers[bidx];
        tex = &w->textures[tidx];
        did_sync_here = true;
      }
      if (ctx->any_gpu_cmd || buf->gpu_dirty) {
        if (!vk_commit_flush_chunk(ctx)) {
          ctx->bad = true;
          ctx->gpu_fatal = true;
          ctx->bad_reason = "software BC blit pre-flush failed";
          return true;
        }
        did_sync_here = true;
      }
      const uint8_t *src_base = buf_cpu_read_ptr(w, buf);
      uint32_t bc_blk_b = kido_bc_block_bytes(tex->sw_bc_mtl_fmt);
      uint32_t dec_px_b = kido_bc_decoded_pixel_bytes(tex->sw_bc_mtl_fmt);
      uint64_t bw = ((uint64_t)c.w + 3ULL) / 4ULL;
      uint64_t bh = ((uint64_t)c.h + 3ULL) / 4ULL;
      uint64_t bc_min_row = bw * bc_blk_b;
      uint64_t bc_bpr = c.bytes_per_row ? c.bytes_per_row : bc_min_row;
      uint64_t bc_bpi = c.bytes_per_image ? c.bytes_per_image : (bc_bpr * bh);
      uint64_t bc_span = (c.d > 1u ? (uint64_t)(c.d - 1u) * bc_bpi : 0ULL) +
                         (bh > 1u ? (bh - 1ULL) * bc_bpr : 0ULL) + bc_min_row;
      if (bc_blk_b == 0u || dec_px_b == 0u ||
          (uint64_t)c.w > UINT64_MAX / dec_px_b ||
          c.buf_offset > buf->aligned_len || bc_span > buf->aligned_len - c.buf_offset) {
        ctx->bad = true;
        ctx->bad_reason = "software BC blit bounds overflow";
        return true;
      }
      uint8_t *priv_bc_tmp = NULL;
      if (!src_base) {
        if (!vk_buf_needs_staging_host_access(buf) || !w->xfer_staging_ptr || w->slot_staging_bytes == 0ULL ||
            bc_span > (256ULL << 20)) {
          ctx->bad = true;
          ctx->bad_reason = "software BC blit source buffer is not host accessible";
          return true;
        }
        priv_bc_tmp = (uint8_t *)malloc((size_t)(bc_span ? bc_span : 1ULL));
        if (!priv_bc_tmp) {
          ctx->bad = true;
          ctx->bad_status = KMTL_ERR_NOMEM;
          ctx->gpu_fatal = ctx->did_intermediate_flush;
          ctx->bad_reason = "host OOM reading private buffer for software BC blit";
          return true;
        }
        bool aux_fatal = false;
        if (!vk_aux_readback_buffer_slice(w, buf->buffer, c.buf_offset, priv_bc_tmp, bc_span,
                                          &aux_fatal)) {
          free(priv_bc_tmp);
          ctx->bad = true;
          ctx->gpu_fatal = aux_fatal || ctx->did_intermediate_flush;
          ctx->bad_reason = "GPU readback failed for private software BC blit";
          return true;
        }
      }
      uint64_t dec_row = (uint64_t)c.w * dec_px_b;
      if (dec_row > UINT64_MAX / 4ULL) {
        free(priv_bc_tmp);
        ctx->bad = true;
        ctx->bad_reason = "software BC blit decoded row overflow";
        return true;
      }
      uint64_t dec_brow_bytes = dec_row * 4ULL;
      if (!slot_ensure_staging(w, slot)) {
        free(priv_bc_tmp);
        ctx->bad = true;
        ctx->bad_status = KMTL_ERR_NOMEM;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        ctx->bad_reason = "failed to allocate slot staging buffer for software BC blit";
        return true;
      }
      if (dec_brow_bytes > w->slot_staging_bytes) {
        free(priv_bc_tmp);
        ctx->bad = true;
        ctx->bad_status = KMTL_ERR_NOMEM;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        ctx->bad_reason = "software BC blit row slab exceeds staging capacity";
        return true;
      }
#if defined(__aarch64__)
      if (!priv_bc_tmp && !buf->mapped && !w->profile.dma_coherent && (did_sync_here || buf->gpu_dirty)) {
        arm64_flush_poc_parallel(w, src_base + c.buf_offset, (size_t)bc_span, true);
      }
#else
      if (!priv_bc_tmp && buf->is_dmabuf) {
        dmabuf_sync(buf->dmabuf_fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
      }
#endif
      const uint8_t *bc_src = priv_bc_tmp ? priv_bc_tmp : (src_base + c.buf_offset);
      uint64_t bc_avail = priv_bc_tmp ? bc_span : (buf->aligned_len - c.buf_offset);
      if (backing_region_covers_full_mip(tex->backing, abs_mip, c.ox, c.oy, c.oz, c.w, c.h, c.d,
                                         abs_slice, 1u, aspect)) {
        tex->backing->needs_clear_mip_mask &= ~(1u << abs_mip);
      } else if (!cmd_ensure_backing_cleared(w, cmd_buf, tex->backing, abs_mip, 1u, slot)) {
        free(priv_bc_tmp);
        ctx->bad = true;
        ctx->gpu_fatal = ctx->did_intermediate_flush || w->aux_gpu_fault;
        ctx->bad_reason = "deferred texture clear failed before software BC blit";
        return true;
      }
      cmd_transition_image(w, cmd_buf, tex->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
      for (uint32_t z = 0u; z < c.d && !ctx->bad; z++) {
        uint64_t z_off = (uint64_t)z * bc_bpi;
        for (uint64_t brow = 0ULL; brow < bh && !ctx->bad; ) {
          uint64_t off = align_up(ctx->staging_cursor, 16ULL);
          uint64_t avail_stg = (off < w->slot_staging_bytes) ? (w->slot_staging_bytes - off) : 0ULL;
          uint64_t max_brows = avail_stg / dec_brow_bytes;
          if (max_brows == 0ULL) {
            if (!ctx->any_gpu_cmd) {
              ctx->staging_cursor = 0ULL;
              kido_vk_align_cache_reset(&slot->align_cache);
              sb_cache_reset(&ctx->sb_cache);
              ctx->bound_bytes_cached_mask = 0u;
              ctx->bound_bytes_ro_mask = 0u;
            } else if (!vk_commit_flush_chunk(ctx)) {
              ctx->bad = true;
              ctx->gpu_fatal = true;
              ctx->bad_reason = "software BC blit staging chunk flush failed";
              break;
            }
            cmd_transition_image(w, cmd_buf, tex->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
            off = align_up(ctx->staging_cursor, 16ULL);
            avail_stg = (off < w->slot_staging_bytes) ? (w->slot_staging_bytes - off) : 0ULL;
            max_brows = avail_stg / dec_brow_bytes;
            if (max_brows == 0ULL) {
              ctx->bad = true;
              ctx->gpu_fatal = ctx->did_intermediate_flush;
              ctx->bad_reason = "software BC blit staging buffer exhausted";
              break;
            }
          }
          uint64_t cbr = bh - brow;
          if (cbr > max_brows) cbr = max_brows;
          uint32_t y_off = (uint32_t)(brow * 4ULL);
          uint64_t y_end = (brow + cbr) * 4ULL;
          if (y_end > (uint64_t)c.h) y_end = (uint64_t)c.h;
          uint32_t y_ext = (uint32_t)(y_end - y_off);
          uint64_t slab_bytes = (uint64_t)y_ext * dec_row;
          uint64_t src_off = z_off + brow * bc_bpr;
          if (src_off > bc_avail ||
              !kido_bc_decode_region(tex->sw_bc_mtl_fmt,
                                     bc_src + src_off, (size_t)(bc_avail - src_off),
                                     bc_bpr, 0ULL,
                                     slot->staging_ptr + off, (size_t)slab_bytes,
                                     dec_row, 0ULL,
                                     c.w, y_ext, 1u)) {
            ctx->bad = true;
            ctx->gpu_fatal = ctx->did_intermediate_flush;
            ctx->bad_reason = "software BC decode failed during buffer-to-texture blit";
            break;
          }
          VkBufferImageCopy breg = {
              .bufferOffset = off,
              .bufferRowLength = 0u,
              .bufferImageHeight = 0u,
              .imageSubresource = {
                  .aspectMask = aspect,
                  .mipLevel = abs_mip,
                  .baseArrayLayer = abs_slice,
                  .layerCount = 1u,
              },
              .imageOffset = {(int32_t)c.ox, (int32_t)(c.oy + y_off), (int32_t)(c.oz + z)},
              .imageExtent = {c.w, y_ext, 1u},
          };
          vkCmdCopyBufferToImage(cmd_buf, slot->staging_buf, tex->backing->image,
                                 VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &breg);
          ctx->staging_cursor = off + slab_bytes;
          slot_note_staging_write(slot, ctx->staging_cursor);
          ctx->any_gpu_cmd = true;
          brow += cbr;
        }
      }
#if !defined(__aarch64__)
      if (!priv_bc_tmp && buf->is_dmabuf) {
        dmabuf_sync(buf->dmabuf_fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
      }
#endif
      free(priv_bc_tmp);
      if (!ctx->bad) {
        /* Leave in TRANSFER_DST_OPTIMAL; next consumer transitions directly with exact stage. */
      }
      return true;
    }
    bool is_d32_fallback_depth = (tex->pixfmt.is_d32s8_fallback_d24s8 &&
                                  aspect == VK_IMAGE_ASPECT_DEPTH_BIT);
    if (tex->pixfmt.is_a8_swizzle) {
      if (is_b2t) {
        /* Expand 1 Bpp Metal A8Unorm guest buffer pixels into 4 Bpp RGBA8 (0,0,0,a).
         * Prefer async GPU compute expansion directly into slot->staging_buf so we
         * avoid synchronous chunk flushes and CPU readback stalls on private/dmabuf buffers. */
        uint64_t src_row_bytes = (uint64_t)c.w;
        uint64_t dst_row_bytes = (uint64_t)c.w * 4ULL;
        uint64_t bpr = c.bytes_per_row ? c.bytes_per_row : src_row_bytes;
        uint64_t bpi = c.bytes_per_image ? c.bytes_per_image : (bpr * (uint64_t)c.h);
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
        if (record_blit_a8_b2t_gpu(ctx, (size_t)bidx, (size_t)tidx, &c, aspect,
                                   abs_mip, abs_slice, bpr, bpi)) {
          return true;
        }
#endif
        /* Fallback: CPU expansion in row slabs when GPU expansion preconditions are unmet. */
        bool did_sync_here = false;
        (void)did_sync_here;
        if (buf->inflight_write_refs > 0u) {
          if (!drain_all_inflight(w)) {
            ctx->bad = true;
            ctx->gpu_fatal = true;
            ctx->bad_reason = "A8Unorm blit buffer drain failed";
            return true;
          }
          buf = &w->buffers[bidx];
          tex = &w->textures[tidx];
          did_sync_here = true;
        }
        if (ctx->any_gpu_cmd || buf->gpu_dirty) {
          if (!vk_commit_flush_chunk(ctx)) {
            ctx->bad = true;
            ctx->gpu_fatal = true;
            ctx->bad_reason = "A8Unorm blit pre-flush failed";
            return true;
          }
          slot = ctx->slot;
          cmd_buf = ctx->cmd_buf;
          did_sync_here = true;
        }
        const uint8_t *src_base = buf_cpu_read_ptr(w, buf);
        bool is_priv_src = (src_base == NULL && vk_buf_needs_staging_host_access(buf));
        if ((!src_base && (!is_priv_src || !w->xfer_staging_ptr || w->slot_staging_bytes == 0ULL)) ||
            !slot_ensure_staging(w, slot)) {
          ctx->bad = true;
          ctx->gpu_fatal = ctx->did_intermediate_flush;
          ctx->bad_reason = "A8Unorm blit source or staging unavailable";
          return true;
        }
        if (dst_row_bytes == 0ULL || dst_row_bytes > w->slot_staging_bytes) {
          ctx->bad = true;
          ctx->gpu_fatal = ctx->did_intermediate_flush;
          ctx->bad_reason = "A8Unorm blit row exceeds staging capacity";
          return true;
        }
#if defined(__aarch64__)
        if (!is_priv_src && !buf->mapped && !w->profile.dma_coherent && (did_sync_here || buf->gpu_dirty)) {
          uint64_t span = (c.d > 1u ? (uint64_t)(c.d - 1u) * bpi : 0ULL) +
                          (c.h > 1u ? (uint64_t)(c.h - 1u) * bpr : 0ULL) + src_row_bytes;
          arm64_flush_poc_parallel(w, src_base + c.buf_offset, (size_t)span, true);
        }
#else
        if (!is_priv_src && buf->is_dmabuf) {
          dmabuf_sync(buf->dmabuf_fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
        }
#endif
        if (backing_region_covers_full_mip(tex->backing, abs_mip, c.ox, c.oy, c.oz, c.w, c.h, c.d,
                                           abs_slice, 1u, aspect)) {
          tex->backing->needs_clear_mip_mask &= ~(1u << abs_mip);
        } else if (!cmd_ensure_backing_cleared(w, cmd_buf, tex->backing, abs_mip, 1u, slot)) {
#if !defined(__aarch64__)
          if (!is_priv_src && buf->is_dmabuf) {
            dmabuf_sync(buf->dmabuf_fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
          }
#endif
          ctx->bad = true;
          ctx->gpu_fatal = ctx->did_intermediate_flush || w->aux_gpu_fault;
          ctx->bad_reason = "deferred texture clear failed before A8Unorm blit";
          return true;
        }
        cmd_transition_image(w, cmd_buf, tex->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
        uint64_t priv_max_rows =
            (is_priv_src && bpr > 0ULL && bpr <= w->slot_staging_bytes)
                ? ((w->slot_staging_bytes - src_row_bytes) / bpr + 1ULL)
                : 1ULL;
        for (uint32_t z = 0u; z < c.d && !ctx->bad; z++) {
          uint64_t z_off = c.buf_offset + (uint64_t)z * bpi;
          for (uint32_t y = 0u; y < c.h && !ctx->bad; ) {
            uint64_t off = align_up(ctx->staging_cursor, 4ULL);
            uint64_t avail_stg = (off < w->slot_staging_bytes) ? (w->slot_staging_bytes - off) : 0ULL;
            uint64_t max_rows = avail_stg / dst_row_bytes;
            if (max_rows == 0ULL) {
              if (!ctx->any_gpu_cmd) {
                ctx->staging_cursor = 0ULL;
                kido_vk_align_cache_reset(&slot->align_cache);
                sb_cache_reset(&ctx->sb_cache);
                ctx->bound_bytes_cached_mask = 0u;
                ctx->bound_bytes_ro_mask = 0u;
              } else if (!vk_commit_flush_chunk(ctx)) {
                ctx->bad = true;
                ctx->gpu_fatal = true;
                ctx->bad_reason = "A8Unorm blit staging flush failed";
                break;
              }
              cmd_transition_image(w, cmd_buf, tex->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
              off = align_up(ctx->staging_cursor, 4ULL);
              avail_stg = (off < w->slot_staging_bytes) ? (w->slot_staging_bytes - off) : 0ULL;
              max_rows = avail_stg / dst_row_bytes;
              if (max_rows == 0ULL) {
                ctx->bad = true;
                ctx->gpu_fatal = ctx->did_intermediate_flush;
                ctx->bad_reason = "A8Unorm blit staging exhausted";
                break;
              }
            }
            uint32_t nrows = c.h - y;
            if ((uint64_t)nrows > max_rows) nrows = (uint32_t)max_rows;
            if (is_priv_src && (uint64_t)nrows > priv_max_rows) nrows = (uint32_t)priv_max_rows;
            if (is_priv_src) {
              uint64_t batch_off = z_off + (uint64_t)y * bpr;
              uint64_t xfer_span = (nrows > 1u ? (uint64_t)(nrows - 1u) * bpr : 0ULL) + src_row_bytes;
              if (batch_off > buf->aligned_len || xfer_span > buf->aligned_len - batch_off) {
                ctx->bad = true;
                ctx->gpu_fatal = ctx->did_intermediate_flush;
                ctx->bad_reason = "A8Unorm private blit source bounds overflow";
                break;
              }
              bool aux_fatal = false;
              if (!vk_aux_xfer_buffer(w, buf->buffer, batch_off, w->xfer_staging_buf,
                                      xfer_span, false, &aux_fatal)) {
                ctx->bad = true;
                ctx->gpu_fatal = aux_fatal || ctx->did_intermediate_flush;
                ctx->bad_reason = "GPU readback failed for private A8Unorm blit";
                break;
              }
              for (uint32_t r = 0u; r < nrows; r++) {
                kido_vk_a8_to_rgba8(w->xfer_staging_ptr + (uint64_t)r * bpr,
                                    slot->staging_ptr + off + (uint64_t)r * dst_row_bytes, c.w);
              }
              memset(w->xfer_staging_ptr, 0, (size_t)xfer_span);
            } else {
              for (uint32_t r = 0u; r < nrows; r++) {
                kido_vk_a8_to_rgba8(src_base + z_off + (uint64_t)(y + r) * bpr,
                                    slot->staging_ptr + off + (uint64_t)r * dst_row_bytes, c.w);
              }
            }
            VkBufferImageCopy breg = {
                .bufferOffset = off,
                .bufferRowLength = 0u,
                .bufferImageHeight = 0u,
                .imageSubresource = {
                    .aspectMask = aspect,
                    .mipLevel = abs_mip,
                    .baseArrayLayer = abs_slice,
                    .layerCount = 1u,
                },
                .imageOffset = {(int32_t)c.ox, (int32_t)(c.oy + y), (int32_t)(c.oz + z)},
                .imageExtent = {c.w, nrows, 1u},
            };
            vkCmdCopyBufferToImage(cmd_buf, slot->staging_buf, tex->backing->image,
                                   VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &breg);
            ctx->staging_cursor = off + (uint64_t)nrows * dst_row_bytes;
            slot_note_staging_write(slot, ctx->staging_cursor);
            ctx->any_gpu_cmd = true;
            y += nrows;
          }
        }
#if !defined(__aarch64__)
        if (!is_priv_src && buf->is_dmabuf) {
          dmabuf_sync(buf->dmabuf_fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
        }
#endif
        return true;
      }

      /* Texture-to-buffer for A8Unorm: copy 4 Bpp RGBA8 from GPU into staging slabs and pack .a -> 1 Bpp. */
      if (ctx->any_gpu_cmd) {
        if (!vk_commit_flush_chunk(ctx)) {
          ctx->bad = true;
          ctx->gpu_fatal = true;
          ctx->bad_reason = "A8Unorm texture-to-buffer pre-flush failed";
          return true;
        }
      }
      if (buf->inflight_refs > 0u || tex->inflight_refs > 0u) {
        if (!drain_all_inflight(w)) {
          ctx->bad = true;
          ctx->gpu_fatal = true;
          ctx->bad_reason = "A8Unorm texture-to-buffer drain failed";
          return true;
        }
        buf = &w->buffers[bidx];
        tex = &w->textures[tidx];
      }
      if (!ensure_backing_cleared_aux(w, tex->backing, abs_mip, 1u)) {
        ctx->bad = true;
        ctx->gpu_fatal = true;
        ctx->bad_reason = "deferred texture clear failed before A8Unorm texture-to-buffer blit";
        return true;
      }
      if (!w->xfer_staging_ptr || w->slot_staging_bytes == 0ULL || w->aux_gpu_fault) {
        ctx->bad = true;
        ctx->gpu_fatal = true;
        ctx->bad_reason = "A8Unorm texture-to-buffer staging unavailable";
        return true;
      }
      uint64_t dst_row_bytes = (uint64_t)c.w;
      uint64_t src_stage_row = (uint64_t)c.w * 4ULL;
      if (src_stage_row == 0ULL || src_stage_row > w->slot_staging_bytes) {
        ctx->bad = true;
        ctx->gpu_fatal = true;
        ctx->bad_reason = "A8Unorm texture-to-buffer row exceeds staging capacity";
        return true;
      }
      uint64_t bpr = c.bytes_per_row ? c.bytes_per_row : dst_row_bytes;
      uint64_t bpi = c.bytes_per_image ? c.bytes_per_image : (bpr * (uint64_t)c.h);
      uint8_t *dst_base =
          vk_buf_needs_staging_host_access(buf)
              ? NULL
              : (buf->mapped ? (uint8_t *)buf->mapped
                             : ((w->shm_base && buf->shm_offset != KMTL_SHM_OFFSET_NONE)
                                    ? (w->shm_base + buf->shm_offset)
                                    : NULL));
      bool is_priv_dst = (dst_base == NULL && vk_buf_needs_staging_host_access(buf));
      if (!dst_base && !is_priv_dst) {
        ctx->bad = true;
        ctx->gpu_fatal = true;
        ctx->bad_reason = "A8Unorm texture-to-buffer destination unavailable";
        return true;
      }
      uint64_t max_rows = w->slot_staging_bytes / src_stage_row;
      if (max_rows == 0ULL) max_rows = 1ULL;
      for (uint32_t z = 0u; z < c.d && !ctx->bad; z++) {
        uint64_t zoff = c.buf_offset + (uint64_t)z * bpi;
        for (uint32_t y = 0u; y < c.h && !ctx->bad; ) {
          uint32_t nrows = c.h - y;
          if ((uint64_t)nrows > max_rows) nrows = (uint32_t)max_rows;
          uint64_t stage_bytes = (uint64_t)nrows * src_stage_row;
          VkCommandBuffer acb = w->aux_cmd_buf;
          VkFence afence = w->aux_fence;
          vkResetCommandBuffer(acb, 0);
          VkCommandBufferBeginInfo cbbi = {
              .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
              .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
          };
          if (vkBeginCommandBuffer(acb, &cbbi) != VK_SUCCESS) {
            ctx->bad = true;
            ctx->gpu_fatal = true;
            ctx->bad_reason = "A8Unorm texture-to-buffer aux begin failed";
            break;
          }
          cmd_transition_image(w, acb, tex->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL);
          VkBufferImageCopy areg = {
              .bufferOffset = 0ULL,
              .bufferRowLength = 0u,
              .bufferImageHeight = 0u,
              .imageSubresource = {
                  .aspectMask = aspect,
                  .mipLevel = abs_mip,
                  .baseArrayLayer = abs_slice,
                  .layerCount = 1u,
              },
              .imageOffset = {(int32_t)c.ox, (int32_t)(c.oy + y), (int32_t)(c.oz + z)},
              .imageExtent = {c.w, nrows, 1u},
          };
          vkCmdCopyImageToBuffer(acb, tex->backing->image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                                 w->xfer_staging_buf, 1u, &areg);
          vk_aux_mem_barrier(
              w, acb,
              VK_PIPELINE_STAGE_2_TRANSFER_BIT,
              VK_ACCESS_2_TRANSFER_WRITE_BIT,
              VK_PIPELINE_STAGE_2_HOST_BIT,
              VK_ACCESS_2_HOST_READ_BIT,
              VK_PIPELINE_STAGE_TRANSFER_BIT,
              VK_ACCESS_TRANSFER_WRITE_BIT,
              VK_PIPELINE_STAGE_HOST_BIT,
              VK_ACCESS_HOST_READ_BIT);
          if (!submit_oneshot_sync_cmd(w, acb, afence)) {
            ctx->bad = true;
            ctx->gpu_fatal = true;
            ctx->bad_reason = "A8Unorm texture-to-buffer GPU readback failed";
            break;
          }
          if (dst_base) {
#if !defined(__aarch64__)
            if (buf->is_dmabuf) {
              dmabuf_sync(buf->dmabuf_fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
            }
#endif
            for (uint32_t r = 0u; r < nrows; r++) {
              kido_vk_rgba8_to_a8(w->xfer_staging_ptr + (uint64_t)r * src_stage_row,
                                  dst_base + zoff + (uint64_t)(y + r) * bpr, c.w);
            }
            if (buf->mapped && vk_buf_has_bar4(buf) && w->shm_base) {
              uint64_t slab_off = zoff + (uint64_t)y * bpr;
              uint64_t slab_span =
                  (nrows > 1u ? (uint64_t)(nrows - 1u) * bpr : 0ULL) + dst_row_bytes;
              if (slab_off <= buf->shm_len && slab_span <= buf->shm_len - slab_off) {
                memcpy(w->shm_base + buf->shm_offset + slab_off,
                       (const uint8_t *)buf->mapped + slab_off,
                       (size_t)slab_span);
              }
            }
#if defined(__aarch64__)
            if (!buf->mapped && !w->profile.dma_coherent) {
              uint64_t slab_span = (nrows > 1u ? (uint64_t)(nrows - 1u) * bpr : 0ULL) + dst_row_bytes;
              arm64_flush_poc_parallel(w, dst_base + zoff + (uint64_t)y * bpr, (size_t)slab_span, false);
            }
#else
            if (buf->is_dmabuf) {
              dmabuf_sync(buf->dmabuf_fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
            }
#endif
          } else {
            /* Pack in-place into front of xfer_staging_ptr (r * dst_row_bytes <= r * src_stage_row). */
            for (uint32_t r = 0u; r < nrows; r++) {
              kido_vk_rgba8_to_a8(w->xfer_staging_ptr + (uint64_t)r * src_stage_row,
                                  w->xfer_staging_ptr + (uint64_t)r * dst_row_bytes, c.w);
            }
            if (bpr == dst_row_bytes) {
              uint64_t dst_off = zoff + (uint64_t)y * bpr;
              uint64_t copy_sz = (uint64_t)nrows * dst_row_bytes;
              if (dst_off > buf->aligned_len || copy_sz > buf->aligned_len - dst_off ||
                  !vk_aux_xfer_buffer(w, buf->buffer, dst_off, w->xfer_staging_buf,
                                      copy_sz, true, NULL)) {
                memset(w->xfer_staging_ptr, 0, (size_t)stage_bytes);
                ctx->bad = true;
                ctx->gpu_fatal = true;
                ctx->bad_reason = "A8Unorm private texture-to-buffer writeback failed";
                break;
              }
            } else {
              vkResetCommandBuffer(acb, 0);
              if (vkBeginCommandBuffer(acb, &cbbi) != VK_SUCCESS) {
                memset(w->xfer_staging_ptr, 0, (size_t)stage_bytes);
                ctx->bad = true;
                ctx->gpu_fatal = true;
                ctx->bad_reason = "A8Unorm private texture-to-buffer aux begin failed";
                break;
              }
              vk_aux_mem_barrier(
                  w, acb,
                  VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT,
                  VK_ACCESS_2_MEMORY_READ_BIT | VK_ACCESS_2_MEMORY_WRITE_BIT,
                  VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                  VK_ACCESS_2_TRANSFER_WRITE_BIT,
                  VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                  VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT,
                  VK_PIPELINE_STAGE_TRANSFER_BIT,
                  VK_ACCESS_TRANSFER_WRITE_BIT);
              VkBufferCopy bcs[64];
              uint32_t nbc = 0u;
              for (uint32_t r = 0u; r < nrows; r++) {
                uint64_t dst_off = zoff + (uint64_t)(y + r) * bpr;
                if (dst_off > buf->aligned_len || dst_row_bytes > buf->aligned_len - dst_off) {
                  ctx->bad = true;
                  ctx->gpu_fatal = true;
                  ctx->bad_reason = "A8Unorm private texture-to-buffer bounds overflow";
                  break;
                }
                bcs[nbc++] = (VkBufferCopy){
                    .srcOffset = (uint64_t)r * dst_row_bytes,
                    .dstOffset = dst_off,
                    .size = dst_row_bytes,
                };
                if (nbc == 64u) {
                  vkCmdCopyBuffer(acb, w->xfer_staging_buf, buf->buffer, nbc, bcs);
                  nbc = 0u;
                }
              }
              if (ctx->bad) {
                memset(w->xfer_staging_ptr, 0, (size_t)stage_bytes);
                break;
              }
              if (nbc > 0u) {
                vkCmdCopyBuffer(acb, w->xfer_staging_buf, buf->buffer, nbc, bcs);
              }
              vk_aux_mem_barrier(
                  w, acb,
                  VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                  VK_ACCESS_2_TRANSFER_WRITE_BIT,
                  VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT,
                  VK_ACCESS_2_MEMORY_READ_BIT | VK_ACCESS_2_MEMORY_WRITE_BIT,
                  VK_PIPELINE_STAGE_TRANSFER_BIT,
                  VK_ACCESS_TRANSFER_WRITE_BIT,
                  VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                  VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT);
              if (!submit_oneshot_sync_cmd(w, acb, afence)) {
                if (!w->aux_gpu_fault || vkDeviceWaitIdle(w->device) == VK_SUCCESS) {
                  memset(w->xfer_staging_ptr, 0, (size_t)stage_bytes);
                }
                ctx->bad = true;
                ctx->gpu_fatal = true;
                ctx->bad_reason = "A8Unorm private texture-to-buffer writeback failed";
                break;
              }
            }
          }
          memset(w->xfer_staging_ptr, 0, (size_t)stage_bytes);
          y += nrows;
        }
      }
      if (!ctx->bad) {
        vk_buf_bump_write_gen(buf);
      }
      kido_vk_align_cache_invalidate_handle(&slot->align_cache, c.buf_handle);
      return true;
    }
    if (is_b2t && is_d32_fallback_depth) {
      /* Convert guest float32 depth values into D24_UNORM via slot staging buffer in row slabs. */
      bool did_sync_here = false;
      (void)did_sync_here;
      if (buf->inflight_write_refs > 0u) {
        if (!drain_all_inflight(w)) {
          ctx->bad = true;
          ctx->gpu_fatal = true;
          ctx->bad_reason = "D24S8 depth blit buffer drain failed";
          return true;
        }
        buf = &w->buffers[bidx];
        tex = &w->textures[tidx];
        did_sync_here = true;
      }
      if (ctx->any_gpu_cmd || buf->gpu_dirty) {
        if (!vk_commit_flush_chunk(ctx)) {
          ctx->bad = true;
          ctx->gpu_fatal = true;
          ctx->bad_reason = "D24S8 depth blit pre-flush failed";
          return true;
        }
        did_sync_here = true;
      }
      const uint8_t *src_base = buf_cpu_read_ptr(w, buf);
      bool is_priv_src = (src_base == NULL && vk_buf_needs_staging_host_access(buf));
      if ((!src_base && (!is_priv_src || !w->xfer_staging_ptr || w->slot_staging_bytes == 0ULL)) ||
          !slot_ensure_staging(w, slot)) {
        ctx->bad = true;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        ctx->bad_reason = "D24S8 depth blit source or staging unavailable";
        return true;
      }
      uint64_t row_bytes = (uint64_t)c.w * 4ULL;
      uint64_t bpr = c.bytes_per_row ? c.bytes_per_row : row_bytes;
      uint64_t bpi = c.bytes_per_image ? c.bytes_per_image : (bpr * (uint64_t)c.h);
      if (row_bytes == 0ULL || row_bytes > w->slot_staging_bytes) {
        ctx->bad = true;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        ctx->bad_reason = "D24S8 depth blit row exceeds staging capacity";
        return true;
      }
#if defined(__aarch64__)
      if (!is_priv_src && !buf->mapped && !w->profile.dma_coherent && (did_sync_here || buf->gpu_dirty)) {
        uint64_t span = (c.d > 1u ? (uint64_t)(c.d - 1u) * bpi : 0ULL) +
                        (c.h > 1u ? (uint64_t)(c.h - 1u) * bpr : 0ULL) + row_bytes;
        arm64_flush_poc_parallel(w, src_base + c.buf_offset, (size_t)span, true);
      }
#endif
      if (backing_region_covers_full_mip(tex->backing, abs_mip, c.ox, c.oy, c.oz, c.w, c.h, c.d,
                                         abs_slice, 1u, aspect)) {
        tex->backing->needs_clear_mip_mask &= ~(1u << abs_mip);
      } else if (!cmd_ensure_backing_cleared(w, cmd_buf, tex->backing, abs_mip, 1u, slot)) {
        ctx->bad = true;
        ctx->gpu_fatal = ctx->did_intermediate_flush || w->aux_gpu_fault;
        ctx->bad_reason = "deferred texture clear failed before D24S8 depth blit";
        return true;
      }
      cmd_transition_image(w, cmd_buf, tex->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
      uint64_t priv_max_rows =
          (is_priv_src && bpr > 0ULL && bpr <= w->slot_staging_bytes)
              ? ((w->slot_staging_bytes - row_bytes) / bpr + 1ULL)
              : 1ULL;
      for (uint32_t z = 0u; z < c.d && !ctx->bad; z++) {
        uint64_t z_off = c.buf_offset + (uint64_t)z * bpi;
        for (uint32_t y = 0u; y < c.h && !ctx->bad; ) {
          uint64_t off = align_up(ctx->staging_cursor, 4ULL);
          uint64_t avail_stg = (off < w->slot_staging_bytes) ? (w->slot_staging_bytes - off) : 0ULL;
          uint64_t max_rows = avail_stg / row_bytes;
          if (max_rows == 0ULL) {
            if (!ctx->any_gpu_cmd) {
              ctx->staging_cursor = 0ULL;
              kido_vk_align_cache_reset(&slot->align_cache);
              sb_cache_reset(&ctx->sb_cache);
              ctx->bound_bytes_cached_mask = 0u;
              ctx->bound_bytes_ro_mask = 0u;
            } else if (!vk_commit_flush_chunk(ctx)) {
              ctx->bad = true;
              ctx->gpu_fatal = true;
              ctx->bad_reason = "D24S8 depth blit staging flush failed";
              break;
            }
            cmd_transition_image(w, cmd_buf, tex->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
            off = align_up(ctx->staging_cursor, 4ULL);
            avail_stg = (off < w->slot_staging_bytes) ? (w->slot_staging_bytes - off) : 0ULL;
            max_rows = avail_stg / row_bytes;
            if (max_rows == 0ULL) {
              ctx->bad = true;
              ctx->gpu_fatal = ctx->did_intermediate_flush;
              ctx->bad_reason = "D24S8 depth blit staging exhausted";
              break;
            }
          }
          uint32_t nrows = c.h - y;
          if ((uint64_t)nrows > max_rows) nrows = (uint32_t)max_rows;
          if (is_priv_src && (uint64_t)nrows > priv_max_rows) nrows = (uint32_t)priv_max_rows;
          if (is_priv_src) {
            uint64_t batch_off = z_off + (uint64_t)y * bpr;
            uint64_t xfer_span = (nrows > 1u ? (uint64_t)(nrows - 1u) * bpr : 0ULL) + row_bytes;
            if (batch_off > buf->aligned_len || xfer_span > buf->aligned_len - batch_off) {
              ctx->bad = true;
              ctx->gpu_fatal = ctx->did_intermediate_flush;
              ctx->bad_reason = "D24S8 private depth blit source bounds overflow";
              break;
            }
            bool aux_fatal = false;
            if (!vk_aux_xfer_buffer(w, buf->buffer, batch_off, w->xfer_staging_buf,
                                    xfer_span, false, &aux_fatal)) {
              ctx->bad = true;
              ctx->gpu_fatal = aux_fatal || ctx->did_intermediate_flush;
              ctx->bad_reason = "GPU readback failed for private D24S8 depth blit";
              break;
            }
            for (uint32_t r = 0u; r < nrows; r++) {
              kido_vk_f32_to_d24_unorm(w->xfer_staging_ptr + (uint64_t)r * bpr,
                                       slot->staging_ptr + off + (uint64_t)r * row_bytes, c.w);
            }
            memset(w->xfer_staging_ptr, 0, (size_t)xfer_span);
          } else {
            for (uint32_t r = 0u; r < nrows; r++) {
              kido_vk_f32_to_d24_unorm(src_base + z_off + (uint64_t)(y + r) * bpr,
                                       slot->staging_ptr + off + (uint64_t)r * row_bytes, c.w);
            }
          }
          VkBufferImageCopy breg = {
              .bufferOffset = off,
              .bufferRowLength = 0u,
              .bufferImageHeight = 0u,
              .imageSubresource = {
                  .aspectMask = aspect,
                  .mipLevel = abs_mip,
                  .baseArrayLayer = abs_slice,
                  .layerCount = 1u,
              },
              .imageOffset = {(int32_t)c.ox, (int32_t)(c.oy + y), (int32_t)(c.oz + z)},
              .imageExtent = {c.w, nrows, 1u},
          };
          vkCmdCopyBufferToImage(cmd_buf, slot->staging_buf, tex->backing->image,
                                 VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &breg);
          ctx->staging_cursor = off + (uint64_t)nrows * row_bytes;
          slot_note_staging_write(slot, ctx->staging_cursor);
          ctx->any_gpu_cmd = true;
          y += nrows;
        }
      }
      return true;
    }
    VkImageLayout xfer_layout = is_b2t ? VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL
                                       : VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
    if (is_b2t && backing_region_covers_full_mip(tex->backing, abs_mip, c.ox, c.oy, c.oz, c.w, c.h,
                                                 c.d, abs_slice, 1u, aspect)) {
      tex->backing->needs_clear_mip_mask &= ~(1u << abs_mip);
    } else if (!cmd_ensure_backing_cleared(w, cmd_buf, tex->backing, abs_mip, 1u, slot)) {
      ctx->bad = true;
      ctx->gpu_fatal = ctx->did_intermediate_flush || w->aux_gpu_fault;
      ctx->bad_reason = "deferred texture clear failed before buffer-texture blit";
      return true;
    }
    {
      vk_barrier_batch_t bb;
      vk_barrier_batch_init(&bb);
      vk_barrier_buf_access(w, cmd_buf, &bb, buf, VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                            is_b2t ? VK_ACCESS_2_TRANSFER_READ_BIT : VK_ACCESS_2_TRANSFER_WRITE_BIT,
                            !is_b2t, ctx->cur_enc_id, false);
      vk_barrier_image_access(w, cmd_buf, &bb, tex->backing, abs_mip, 1u, xfer_layout,
                              VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                              is_b2t ? VK_ACCESS_2_TRANSFER_WRITE_BIT : VK_ACCESS_2_TRANSFER_READ_BIT,
                              is_b2t, ctx->cur_enc_id, false);
      vk_barrier_batch_flush(w, cmd_buf, &bb);
    }
    VkBufferImageCopy reg = {
        .bufferOffset = c.buf_offset,
        .bufferRowLength = row_len,
        .bufferImageHeight = img_h,
        .imageSubresource = {
            .aspectMask = aspect,
            .mipLevel = abs_mip,
            .baseArrayLayer = abs_slice,
            .layerCount = 1,
        },
        .imageOffset = {(int32_t)c.ox, (int32_t)c.oy, (int32_t)c.oz},
        .imageExtent = {c.w, c.h, c.d},
    };
    if (is_b2t) {
      vkCmdCopyBufferToImage(cmd_buf, buf->buffer, tex->backing->image, xfer_layout, 1, &reg);
    } else {
      vkCmdCopyImageToBuffer(cmd_buf, tex->backing->image, xfer_layout, buf->buffer, 1, &reg);
    }
    ctx->any_gpu_cmd = true;
    /* Mask undefined top 8 bits of D24_UNORM_S8_UINT depth readbacks before guest exposure. */
    if (!is_b2t && tex->backing->vk_format == VK_FORMAT_D24_UNORM_S8_UINT &&
        aspect == VK_IMAGE_ASPECT_DEPTH_BIT) {
      if (!vk_commit_flush_chunk(ctx)) {
        ctx->bad = true;
        ctx->gpu_fatal = true;
        ctx->bad_reason = "D24S8 depth blit mask flush failed";
        return true;
      }
      uint8_t *dst_base =
          vk_buf_needs_staging_host_access(buf)
              ? NULL
              : (buf->mapped ? (uint8_t *)buf->mapped
                             : ((w->shm_base && buf->shm_offset != KMTL_SHM_OFFSET_NONE)
                                    ? (w->shm_base + buf->shm_offset)
                                    : NULL));
      if (dst_base) {
        uint64_t row_bytes = (uint64_t)c.w * 4ULL;
        uint64_t bpr = c.bytes_per_row ? c.bytes_per_row : row_bytes;
        uint64_t bpi = c.bytes_per_image ? c.bytes_per_image : (bpr * (uint64_t)c.h);
#if defined(__aarch64__)
        if (!buf->mapped && !w->profile.dma_coherent) {
          uint64_t span = (c.d > 1u ? (uint64_t)(c.d - 1u) * bpi : 0ULL) +
                          (c.h > 1u ? (uint64_t)(c.h - 1u) * bpr : 0ULL) + row_bytes;
          arm64_flush_poc_parallel(w, dst_base + c.buf_offset, (size_t)span, true);
        }
#endif
        for (uint32_t z = 0u; z < c.d; z++) {
          uint64_t zoff = c.buf_offset + (uint64_t)z * bpi;
          for (uint32_t y = 0u; y < c.h; y++) {
            uint8_t *rp_row = dst_base + zoff + (uint64_t)y * bpr;
            if (is_d32_fallback_depth) {
              kido_vk_d24_unorm_to_f32(rp_row, rp_row, c.w);
            } else {
              for (uint64_t xo = 0ULL; xo + 4ULL <= row_bytes; xo += 4ULL) {
                uint32_t px = 0u;
                memcpy(&px, rp_row + xo, 4u);
                px &= 0x00FFFFFFu;
                memcpy(rp_row + xo, &px, 4u);
              }
            }
          }
        }
#if defined(__aarch64__)
        if (!buf->mapped && !w->profile.dma_coherent) {
          uint64_t span = (c.d > 1u ? (uint64_t)(c.d - 1u) * bpi : 0ULL) +
                          (c.h > 1u ? (uint64_t)(c.h - 1u) * bpr : 0ULL) + row_bytes;
          arm64_flush_poc_parallel(w, dst_base + c.buf_offset, (size_t)span, false);
        }
#endif
      } else if (vk_buf_needs_staging_host_access(buf) && w->xfer_staging_ptr && w->slot_staging_bytes > 0ULL) {
        uint64_t row_bytes = (uint64_t)c.w * 4ULL;
        uint64_t bpr = c.bytes_per_row ? c.bytes_per_row : row_bytes;
        uint64_t bpi = c.bytes_per_image ? c.bytes_per_image : (bpr * (uint64_t)c.h);
        if (row_bytes == 0ULL || row_bytes > w->slot_staging_bytes) {
          ctx->bad = true;
          ctx->gpu_fatal = true;
          ctx->bad_reason = "D24S8 private depth blit row exceeds staging capacity";
          return true;
        }
        uint64_t max_rows = (bpr > 0ULL && bpr <= w->slot_staging_bytes)
                                ? ((w->slot_staging_bytes - row_bytes) / bpr + 1ULL)
                                : 1ULL;
        for (uint32_t z = 0u; z < c.d && !ctx->bad; z++) {
          uint64_t zoff = c.buf_offset + (uint64_t)z * bpi;
          for (uint32_t y = 0u; y < c.h && !ctx->bad; ) {
            uint32_t nrows = c.h - y;
            if ((uint64_t)nrows > max_rows) nrows = (uint32_t)max_rows;
            uint64_t batch_off = zoff + (uint64_t)y * bpr;
            uint64_t span = (nrows > 1u ? (uint64_t)(nrows - 1u) * bpr : 0ULL) + row_bytes;
            if (batch_off > buf->aligned_len || span > buf->aligned_len - batch_off ||
                !vk_aux_xfer_buffer(w, buf->buffer, batch_off, w->xfer_staging_buf,
                                    span, false, NULL)) {
              ctx->bad = true;
              ctx->gpu_fatal = true;
              ctx->bad_reason = "D24S8 private depth readback failed";
              break;
            }
            for (uint32_t r = 0u; r < nrows; r++) {
              uint8_t *rp_row = w->xfer_staging_ptr + (uint64_t)r * bpr;
              if (is_d32_fallback_depth) {
                kido_vk_d24_unorm_to_f32(rp_row, rp_row, c.w);
              } else {
                for (uint64_t xo = 0ULL; xo + 4ULL <= row_bytes; xo += 4ULL) {
                  uint32_t px = 0u;
                  memcpy(&px, rp_row + xo, 4u);
                  px &= 0x00FFFFFFu;
                  memcpy(rp_row + xo, &px, 4u);
                }
              }
            }
            if (!vk_aux_xfer_buffer(w, buf->buffer, batch_off, w->xfer_staging_buf,
                                    span, true, NULL)) {
              ctx->bad = true;
              ctx->gpu_fatal = true;
              ctx->bad_reason = "D24S8 private depth writeback failed";
              break;
            }
            memset(w->xfer_staging_ptr, 0, (size_t)span);
            y += nrows;
          }
        }
      } else {
        ctx->bad = true;
        ctx->gpu_fatal = true;
        ctx->bad_reason = "D24S8 depth blit readback staging unavailable";
        return true;
      }
    }
    return true;
  }

  case KMTL_CMD_BLIT_COPY_TEXTURE_TO_TEXTURE: {
    struct kmtl_cmd_blit_tex_tex c;
    memcpy(&c, rec, sizeof(c));
    ssize_t sidx = find_texture_idx(w, c.src_handle, req->client_id);
    ssize_t didx = find_texture_idx(w, c.dst_handle, req->client_id);
    if (sidx < 0 || didx < 0) {
      ctx->bad = true;
      ctx->gpu_fatal = ctx->did_intermediate_flush;
      ctx->bad_reason = "unknown texture handle in texture-to-texture blit";
      return true;
    }
    vk_texture_t *src = &w->textures[sidx];
    vk_texture_t *dst = &w->textures[didx];
    uint32_t abs_smip = src->base_level + c.src_level;
    uint32_t abs_dmip = dst->base_level + c.dst_level;
    uint32_t abs_sslice = (src->mtl_texture_type == 7u) ? 0u : (src->base_slice + c.src_slice);
    uint32_t abs_dslice = (dst->mtl_texture_type == 7u) ? 0u : (dst->base_slice + c.dst_slice);
    if (src->sw_astc_mtl_fmt != 0u && src->backing->astc_shadow && dst->backing->astc_shadow) {
      if (ctx->any_gpu_cmd) {
        if (!vk_commit_flush_chunk(ctx)) {
          ctx->bad = true;
          ctx->gpu_fatal = true;
          ctx->bad_reason = "software ASTC texture-to-texture pre-flush failed";
          return true;
        }
      }
      if (src->inflight_refs > 0u || dst->inflight_refs > 0u) {
        if (!drain_all_inflight(w)) {
          ctx->bad = true;
          ctx->gpu_fatal = true;
          ctx->bad_reason = "software ASTC texture-to-texture drain failed";
          return true;
        }
        sidx = find_texture_idx(w, c.src_handle, req->client_id);
        didx = find_texture_idx(w, c.dst_handle, req->client_id);
        if (sidx < 0 || didx < 0) {
          ctx->bad = true;
          ctx->gpu_fatal = true;
          ctx->bad_reason = "texture vanished during software ASTC texture-to-texture drain";
          return true;
        }
        src = &w->textures[sidx];
        dst = &w->textures[didx];
      }
      uint64_t max_sh = vk_astc_shadow_budget_cap(w, dst->backing->astc_shadow);
      uint64_t delta = 0ULL;
      if (!kido_astc_shadow_copy_region(dst->backing->astc_shadow, abs_dslice, abs_dmip,
                                        c.dst_x, c.dst_y, c.dst_z, src->backing->astc_shadow,
                                        abs_sslice, abs_smip, c.src_x, c.src_y, c.src_z,
                                        c.w, c.h, c.d, max_sh, &delta)) {
        ctx->bad = true;
        ctx->bad_status = KMTL_ERR_NOMEM;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        ctx->bad_reason = "software ASTC shadow copy failed";
        return true;
      }
      w->tex_vram_bytes += delta;
      bool was_dirty = false;
      (void)kido_astc_shadow_get_subimg(dst->backing->astc_shadow, abs_dslice, abs_dmip, NULL,
                                        NULL, NULL, &was_dirty);
      bool gpu_fatal = false;
      bool sync_ok = false;
      if (was_dirty) {
        uint32_t mw = 0u, mh = 0u, md = 0u;
        if (kido_astc_shadow_subimg_dims(dst->backing->astc_shadow, abs_dmip, &mw, &mh, &md, NULL,
                                         NULL, NULL)) {
          sync_ok = vk_tex_sync_astc_subrect(w, dst->backing, abs_dslice, abs_dmip, 0u, 0u, 0u,
                                             mw, mh, md, &gpu_fatal);
        }
      } else {
        sync_ok = vk_tex_sync_astc_subrect(w, dst->backing, abs_dslice, abs_dmip, c.dst_x, c.dst_y,
                                           c.dst_z, c.w, c.h, c.d, &gpu_fatal);
      }
      if (!sync_ok) {
        (void)kido_astc_shadow_set_subimg_dirty(dst->backing->astc_shadow, abs_dslice, abs_dmip,
                                                true);
        ctx->bad = true;
        ctx->gpu_fatal = gpu_fatal || ctx->did_intermediate_flush;
        ctx->bad_reason = "software ASTC GPU sync failed during texture-to-texture copy";
        return true;
      }
      if (was_dirty) {
        (void)kido_astc_shadow_set_subimg_dirty(dst->backing->astc_shadow, abs_dslice, abs_dmip,
                                                false);
      }
      ctx->did_intermediate_flush = true;
      slot_sync_tex_layout_snapshot(w, ctx->slot, (size_t)didx);
      return true;
    }
    if (!cmd_ensure_backing_cleared(w, cmd_buf, src->backing, abs_smip, 1u, slot)) {
      ctx->bad = true;
      ctx->gpu_fatal = ctx->did_intermediate_flush || w->aux_gpu_fault;
      ctx->bad_reason = "deferred texture clear failed before texture-to-texture copy";
      return true;
    }
    if ((src->backing != dst->backing || abs_smip != abs_dmip) &&
        backing_region_covers_full_mip(dst->backing, abs_dmip, c.dst_x, c.dst_y, c.dst_z,
                                       c.w, c.h, c.d, abs_dslice, 1u, dst->pixfmt.aspect_mask)) {
      dst->backing->needs_clear_mip_mask &= ~(1u << abs_dmip);
    } else if (!cmd_ensure_backing_cleared(w, cmd_buf, dst->backing, abs_dmip, 1u, slot)) {
      ctx->bad = true;
      ctx->gpu_fatal = ctx->did_intermediate_flush || w->aux_gpu_fault;
      ctx->bad_reason = "deferred texture clear failed for destination texture copy";
      return true;
    }
    VkImageLayout src_l = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
    VkImageLayout dst_l = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
    {
      vk_barrier_batch_t bb;
      vk_barrier_batch_init(&bb);
      if (src->backing == dst->backing && abs_smip == abs_dmip) {
        src_l = VK_IMAGE_LAYOUT_GENERAL;
        dst_l = VK_IMAGE_LAYOUT_GENERAL;
        vk_barrier_image_access(w, cmd_buf, &bb, src->backing, abs_smip, 1u, VK_IMAGE_LAYOUT_GENERAL,
                                VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                                VK_ACCESS_2_TRANSFER_READ_BIT | VK_ACCESS_2_TRANSFER_WRITE_BIT,
                                true, ctx->cur_enc_id, false);
      } else {
        vk_barrier_image_access(w, cmd_buf, &bb, src->backing, abs_smip, 1u, src_l,
                                VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_READ_BIT,
                                false, ctx->cur_enc_id, false);
        vk_barrier_image_access(w, cmd_buf, &bb, dst->backing, abs_dmip, 1u, dst_l,
                                VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                                true, ctx->cur_enc_id, false);
      }
      vk_barrier_batch_flush(w, cmd_buf, &bb);
    }
    VkImageCopy reg = {
        .srcSubresource = {src->pixfmt.aspect_mask, abs_smip, abs_sslice, 1},
        .srcOffset = {(int32_t)c.src_x, (int32_t)c.src_y, (int32_t)c.src_z},
        .dstSubresource = {dst->pixfmt.aspect_mask, abs_dmip, abs_dslice, 1},
        .dstOffset = {(int32_t)c.dst_x, (int32_t)c.dst_y, (int32_t)c.dst_z},
        .extent = {c.w, c.h, c.d},
    };
    vkCmdCopyImage(cmd_buf, src->backing->image, src_l, dst->backing->image, dst_l, 1, &reg);
    ctx->any_gpu_cmd = true;
    return true;
  }

  case KMTL_CMD_BLIT_GENERATE_MIPMAPS: {
    struct kmtl_cmd_blit_gen_mipmaps c;
    memcpy(&c, rec, sizeof(c));
    vk_texture_t *tex = &w->textures[find_texture_idx(w, c.tex_handle, req->client_id)];
    if (tex->mip_levels > 1u) {
      if (!cmd_ensure_backing_cleared(w, cmd_buf, tex->backing, tex->base_level, 1u, slot)) {
        ctx->bad = true;
        ctx->gpu_fatal = ctx->did_intermediate_flush || w->aux_gpu_fault;
        ctx->bad_reason = "deferred texture clear failed before generateMipmaps";
        return true;
      }
      VkFilter filt = tex->can_linear_blit ? VK_FILTER_LINEAR : VK_FILTER_NEAREST;
      uint32_t layer_base = (tex->mtl_texture_type == 7u) ? 0u : tex->base_slice;
      uint32_t layer_cnt = (tex->mtl_texture_type == 7u) ? 1u : tex->total_slices;
      bool full_layers = (tex->backing->img_type == VK_IMAGE_TYPE_3D) ||
                         (layer_base == 0u && layer_cnt == tex->backing->array_layers);
      for (uint32_t m = 1u; m < tex->mip_levels && !ctx->bad; m++) {
        uint32_t smip = tex->base_level + m - 1u;
        uint32_t dmip = tex->base_level + m;
        if (full_layers) {
          tex->backing->needs_clear_mip_mask &= ~(1u << dmip);
        } else if (!cmd_ensure_backing_cleared(w, cmd_buf, tex->backing, dmip, 1u, slot)) {
          ctx->bad = true;
          ctx->gpu_fatal = ctx->did_intermediate_flush || w->aux_gpu_fault;
          ctx->bad_reason = "deferred texture clear failed during generateMipmaps";
          break;
        }
        {
          vk_barrier_batch_t bb;
          vk_barrier_batch_init(&bb);
          vk_barrier_image_access(w, cmd_buf, &bb, tex->backing, smip, 1u,
                                  VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                                  VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_READ_BIT,
                                  false, ctx->cur_enc_id, false);
          vk_barrier_image_access(w, cmd_buf, &bb, tex->backing, dmip, 1u,
                                  VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                                  VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                                  true, ctx->cur_enc_id, false);
          vk_barrier_batch_flush(w, cmd_buf, &bb);
        }
        int32_t sw = (int32_t)(tex->width >> (m - 1u)); if (sw < 1) sw = 1;
        int32_t sh = (int32_t)(tex->height >> (m - 1u)); if (sh < 1) sh = 1;
        int32_t sd = (int32_t)(tex->depth >> (m - 1u)); if (sd < 1) sd = 1;
        int32_t dw = (int32_t)(tex->width >> m); if (dw < 1) dw = 1;
        int32_t dh = (int32_t)(tex->height >> m); if (dh < 1) dh = 1;
        int32_t dd = (int32_t)(tex->depth >> m); if (dd < 1) dd = 1;
        VkImageBlit blit = {
            .srcSubresource = {tex->pixfmt.aspect_mask, smip, layer_base, layer_cnt},
            .srcOffsets = {{0, 0, 0}, {sw, sh, sd}},
            .dstSubresource = {tex->pixfmt.aspect_mask, dmip, layer_base, layer_cnt},
            .dstOffsets = {{0, 0, 0}, {dw, dh, dd}},
        };
        vkCmdBlitImage(cmd_buf, tex->backing->image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                       tex->backing->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &blit, filt);
      }
      ctx->any_gpu_cmd = true;
    }
    return true;
  }

  default:
    return false;
  }
}
