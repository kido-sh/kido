/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_worker_internal.h"

void backing_release(worker_t *w, vk_image_backing_t *bk) {
  if (!bk) return;
  if (bk->ref_count > 1u) {
    bk->ref_count--;
    return;
  }
  if (bk->plane1_backing) {
    backing_release(w, bk->plane1_backing);
    bk->plane1_backing = NULL;
  }
  if (w->tex_vram_bytes >= bk->allocated_bytes) w->tex_vram_bytes -= bk->allocated_bytes;
  else w->tex_vram_bytes = 0ULL;
  if (bk->image) vkDestroyImage(w->device, bk->image, NULL);
  if (bk->memory) vkFreeMemory(w->device, bk->memory, NULL);
  free(bk);
}

void destroy_texture_slot_now(worker_t *w, vk_texture_t *t) {
  if (!t->active) return;
  if (t->attach_view && t->attach_view != t->sample_view) {
    vkDestroyImageView(w->device, t->attach_view, NULL);
  }
  if (t->sample_view) {
    vkDestroyImageView(w->device, t->sample_view, NULL);
  }
  backing_release(w, t->backing);
  memset(t, 0, sizeof(*t));
}

void iosurf_drop_backing_cb(void *backing, void *ctx) {
  backing_release((worker_t *)ctx, (vk_image_backing_t *)backing);
}

static bool texture_owned_by_surface(const worker_t *w, uint64_t tex_handle) {
  if (!w || !w->surfaces_init || tex_handle == 0u) return false;
  for (uint32_t i = 0u; i < w->surfaces.count; i++) {
    const kmtl_surface_t *s = &w->surfaces.items[i];
    for (uint32_t j = 0u; j < s->drawable_count && j < KMTL_MAX_SWAPCHAIN_DRAWABLES; j++) {
      if (s->slots[j].tex_handle == tex_handle) return true;
    }
  }
  return false;
}

void destroy_texture_slot(worker_t *w, vk_texture_t *t) {
  if (!t->active) return;
  if (t->handle != 0u && w->iosurfaces.initialized) {
    kido_vk_iosurf_release_handle(&w->iosurfaces, t->handle, iosurf_drop_backing_cb, w);
  }
  if (t->inflight_refs > 0) {
    t->pending_destroy = true;
    t->handle = 0;
    return;
  }
  destroy_texture_slot_now(w, t);
}

void destroy_sampler_slot_now(worker_t *w, vk_sampler_t *s) {
  if (!s->active) return;
  if (s->sampler) vkDestroySampler(w->device, s->sampler, NULL);
  memset(s, 0, sizeof(*s));
}

void destroy_sampler_slot(worker_t *w, vk_sampler_t *s) {
  if (!s->active) return;
  if (s->inflight_refs > 0) {
    s->pending_destroy = true;
    s->handle = 0;
    return;
  }
  destroy_sampler_slot_now(w, s);
}

void destroy_depth_stencil_slot(vk_depth_stencil_t *d) {
  if (!d->active) return;
  memset(d, 0, sizeof(*d));
}

#define KMTL_VK_WRITE_ACCESS_MASK                                                  \
  (VK_ACCESS_2_SHADER_WRITE_BIT | VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT |           \
   VK_ACCESS_2_TRANSFER_WRITE_BIT | VK_ACCESS_2_COLOR_ATTACHMENT_WRITE_BIT |       \
   VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT | VK_ACCESS_2_MEMORY_WRITE_BIT | \
   VK_ACCESS_2_HOST_WRITE_BIT)

static inline void sync_state_normalize(vk_sync_state_t *st, uint64_t epoch) {
  if (st->epoch != epoch) {
    memset(st, 0, sizeof(*st));
    st->epoch = epoch;
  }
}

void vk_barrier_batch_flush(const worker_t *w, VkCommandBuffer cb, vk_barrier_batch_t *b) {
  if (!w || !b || (b->n_img == 0u && b->n_buf == 0u)) return;
  if (w->has_sync2 && w->pfn_cmd_pipeline_barrier2) {
    VkDependencyInfo dep = {
        .sType = VK_STRUCTURE_TYPE_DEPENDENCY_INFO,
        .bufferMemoryBarrierCount = b->n_buf,
        .pBufferMemoryBarriers = b->n_buf ? b->buf : NULL,
        .imageMemoryBarrierCount = b->n_img,
        .pImageMemoryBarriers = b->n_img ? b->img : NULL,
    };
    w->pfn_cmd_pipeline_barrier2(cb, &dep);
  } else {
    VkMemoryBarrier mb = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT | VK_ACCESS_TRANSFER_WRITE_BIT,
        .dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT |
                         VK_ACCESS_TRANSFER_READ_BIT | VK_ACCESS_TRANSFER_WRITE_BIT |
                         VK_ACCESS_INDIRECT_COMMAND_READ_BIT,
    };
    vkCmdPipelineBarrier(cb,
                         VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT,
                         VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT |
                             VK_PIPELINE_STAGE_DRAW_INDIRECT_BIT,
                         0, 1, &mb, 0, NULL, 0, NULL);
  }
  b->n_img = 0u;
  b->n_buf = 0u;
}

void vk_barrier_buf_access(worker_t *w,
                           VkCommandBuffer cb,
                           vk_barrier_batch_t *b,
                           vk_buffer_t *buf,
                           VkPipelineStageFlags2 dst_stage,
                           VkAccessFlags2 dst_access,
                           bool is_write,
                           uint64_t enc_id,
                           bool skip_same_enc) {
  if (!w || !b || !buf || buf->buffer == VK_NULL_HANDLE) return;
  vk_sync_state_t *st = &buf->sync;
  sync_state_normalize(st, w->sync_epoch);

  if (is_write) {
    VkPipelineStageFlags2 src_wr =
        (skip_same_enc && st->write_enc_id == enc_id) ? 0ULL : st->write_stage;
    VkAccessFlags2 src_wr_acc =
        (skip_same_enc && st->write_enc_id == enc_id) ? 0ULL : st->write_access;
    VkPipelineStageFlags2 src_rd =
        (skip_same_enc && st->read_enc_id == enc_id) ? 0ULL : st->pending_read_stages;
    VkPipelineStageFlags2 src_stage = src_wr | src_rd;
    if (src_stage != 0ULL) {
      if (b->n_buf == KMTL_BARRIER_BATCH_CAP) vk_barrier_batch_flush(w, cb, b);
      b->buf[b->n_buf++] = (VkBufferMemoryBarrier2){
          .sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER_2,
          .srcStageMask = src_stage,
          .srcAccessMask = src_wr_acc,
          .dstStageMask = dst_stage,
          .dstAccessMask = dst_access,
          .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .buffer = buf->buffer,
          .offset = 0ULL,
          .size = VK_WHOLE_SIZE,
      };
    }
    VkAccessFlags2 wr_acc = dst_access & KMTL_VK_WRITE_ACCESS_MASK;
    if (skip_same_enc && st->write_enc_id == enc_id) {
      st->write_stage |= dst_stage;
      st->write_access |= wr_acc;
    } else {
      st->write_stage = dst_stage;
      st->write_access = wr_acc;
      st->write_enc_id = enc_id;
    }
    st->synced_read_stages = 0ULL;
    st->synced_read_access = 0ULL;
    if (!(skip_same_enc && st->read_enc_id == enc_id)) {
      st->pending_read_stages = 0ULL;
      st->read_enc_id = 0ULL;
    }
  } else {
    bool has_prior_write = (st->write_stage != 0ULL) &&
                           !(skip_same_enc && st->write_enc_id == enc_id);
    if (has_prior_write &&
        (((st->synced_read_stages & dst_stage) != dst_stage) ||
         ((st->synced_read_access & dst_access) != dst_access))) {
      if (b->n_buf == KMTL_BARRIER_BATCH_CAP) vk_barrier_batch_flush(w, cb, b);
      b->buf[b->n_buf++] = (VkBufferMemoryBarrier2){
          .sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER_2,
          .srcStageMask = st->write_stage,
          .srcAccessMask = st->write_access,
          .dstStageMask = dst_stage,
          .dstAccessMask = dst_access,
          .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .buffer = buf->buffer,
          .offset = 0ULL,
          .size = VK_WHOLE_SIZE,
      };
      st->synced_read_stages |= dst_stage;
      st->synced_read_access |= dst_access;
    }
    st->pending_read_stages |= dst_stage;
    st->read_enc_id = enc_id;
  }
}

void vk_barrier_image_access(worker_t *w,
                             VkCommandBuffer cb,
                             vk_barrier_batch_t *b,
                             vk_image_backing_t *bk,
                             uint32_t base_mip,
                             uint32_t mip_count,
                             VkImageLayout new_layout,
                             VkPipelineStageFlags2 dst_stage,
                             VkAccessFlags2 dst_access,
                             bool is_write,
                             uint64_t enc_id,
                             bool skip_same_enc) {
  if (!w || !b || !bk || mip_count == 0u || base_mip >= bk->mip_levels || base_mip >= 16u) return;
  if (mip_count > bk->mip_levels - base_mip) mip_count = bk->mip_levels - base_mip;
  if (base_mip + mip_count > 16u) mip_count = 16u - base_mip;

  uint32_t end = base_mip + mip_count;
  for (uint32_t m = base_mip; m < end; m++) {
    vk_sync_state_t *st = &bk->mip_sync[m];
    sync_state_normalize(st, w->sync_epoch);
    VkImageLayout old_l = bk->mip_layouts[m];
    bool layout_change = (old_l != new_layout);

    if (layout_change) {
      VkPipelineStageFlags2 src_stage = st->write_stage | st->pending_read_stages;
      VkAccessFlags2 src_access = st->write_access;
      if (src_stage == 0ULL) {
        src_stage = VK_PIPELINE_STAGE_2_NONE;
        src_access = 0ULL;
      }
      if (b->n_img == KMTL_BARRIER_BATCH_CAP) vk_barrier_batch_flush(w, cb, b);
      b->img[b->n_img++] = (VkImageMemoryBarrier2){
          .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER_2,
          .srcStageMask = src_stage,
          .srcAccessMask = src_access,
          .dstStageMask = dst_stage,
          .dstAccessMask = dst_access,
          .oldLayout = old_l,
          .newLayout = new_layout,
          .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .image = bk->image,
          .subresourceRange = {
              .aspectMask = bk->aspect_mask,
              .baseMipLevel = m,
              .levelCount = 1u,
              .baseArrayLayer = 0u,
              .layerCount = bk->array_layers,
          },
      };
      bk->mip_layouts[m] = new_layout;
      if (is_write) {
        st->write_stage = dst_stage;
        st->write_access = dst_access & KMTL_VK_WRITE_ACCESS_MASK;
        st->write_enc_id = enc_id;
        st->synced_read_stages = 0ULL;
        st->synced_read_access = 0ULL;
        st->pending_read_stages = 0ULL;
        st->read_enc_id = 0ULL;
      } else {
        /* Layout transition completes before dst_stage and makes prior writes available. */
        st->write_stage = dst_stage;
        st->write_access = 0ULL;
        st->write_enc_id = enc_id;
        st->synced_read_stages = dst_stage;
        st->synced_read_access = dst_access;
        st->pending_read_stages = dst_stage;
        st->read_enc_id = enc_id;
      }
    } else if (is_write) {
      VkPipelineStageFlags2 src_wr =
          (skip_same_enc && st->write_enc_id == enc_id) ? 0ULL : st->write_stage;
      VkAccessFlags2 src_wr_acc =
          (skip_same_enc && st->write_enc_id == enc_id) ? 0ULL : st->write_access;
      VkPipelineStageFlags2 src_rd =
          (skip_same_enc && st->read_enc_id == enc_id) ? 0ULL : st->pending_read_stages;
      VkPipelineStageFlags2 src_stage = src_wr | src_rd;
      if (src_stage != 0ULL) {
        if (b->n_img == KMTL_BARRIER_BATCH_CAP) vk_barrier_batch_flush(w, cb, b);
        b->img[b->n_img++] = (VkImageMemoryBarrier2){
            .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER_2,
            .srcStageMask = src_stage,
            .srcAccessMask = src_wr_acc,
            .dstStageMask = dst_stage,
            .dstAccessMask = dst_access,
            .oldLayout = old_l,
            .newLayout = new_layout,
            .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
            .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
            .image = bk->image,
            .subresourceRange = {
                .aspectMask = bk->aspect_mask,
                .baseMipLevel = m,
                .levelCount = 1u,
                .baseArrayLayer = 0u,
                .layerCount = bk->array_layers,
            },
        };
      }
      VkAccessFlags2 wr_acc = dst_access & KMTL_VK_WRITE_ACCESS_MASK;
      if (skip_same_enc && st->write_enc_id == enc_id) {
        st->write_stage |= dst_stage;
        st->write_access |= wr_acc;
      } else {
        st->write_stage = dst_stage;
        st->write_access = wr_acc;
        st->write_enc_id = enc_id;
      }
      st->synced_read_stages = 0ULL;
      st->synced_read_access = 0ULL;
      if (!(skip_same_enc && st->read_enc_id == enc_id)) {
        st->pending_read_stages = 0ULL;
        st->read_enc_id = 0ULL;
      }
    } else {
      bool has_prior_write = (st->write_stage != 0ULL) &&
                             !(skip_same_enc && st->write_enc_id == enc_id);
      if (has_prior_write &&
          (((st->synced_read_stages & dst_stage) != dst_stage) ||
           ((st->synced_read_access & dst_access) != dst_access))) {
        if (b->n_img == KMTL_BARRIER_BATCH_CAP) vk_barrier_batch_flush(w, cb, b);
        b->img[b->n_img++] = (VkImageMemoryBarrier2){
            .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER_2,
            .srcStageMask = st->write_stage,
            .srcAccessMask = st->write_access,
            .dstStageMask = dst_stage,
            .dstAccessMask = dst_access,
            .oldLayout = old_l,
            .newLayout = new_layout,
            .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
            .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
            .image = bk->image,
            .subresourceRange = {
                .aspectMask = bk->aspect_mask,
                .baseMipLevel = m,
                .levelCount = 1u,
                .baseArrayLayer = 0u,
                .layerCount = bk->array_layers,
            },
        };
        st->synced_read_stages |= dst_stage;
        st->synced_read_access |= dst_access;
      }
      st->pending_read_stages |= dst_stage;
      st->read_enc_id = enc_id;
    }
  }
}

void layout_stage_access(VkImageLayout layout,
                                VkPipelineStageFlags2 *out_stage,
                                VkAccessFlags2 *out_access) {
  switch ((uint32_t)layout) {
  case VK_IMAGE_LAYOUT_UNDEFINED:
    *out_stage = VK_PIPELINE_STAGE_2_NONE;
    *out_access = 0;
    break;
  case VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL:
    *out_stage = VK_PIPELINE_STAGE_2_TRANSFER_BIT;
    *out_access = VK_ACCESS_2_TRANSFER_READ_BIT;
    break;
  case VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL:
    *out_stage = VK_PIPELINE_STAGE_2_TRANSFER_BIT;
    *out_access = VK_ACCESS_2_TRANSFER_WRITE_BIT;
    break;
  case VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL:
    *out_stage = VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT | VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT;
    *out_access = VK_ACCESS_2_SHADER_SAMPLED_READ_BIT;
    break;
  case VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL:
    *out_stage = VK_PIPELINE_STAGE_2_COLOR_ATTACHMENT_OUTPUT_BIT;
    *out_access = VK_ACCESS_2_COLOR_ATTACHMENT_READ_BIT | VK_ACCESS_2_COLOR_ATTACHMENT_WRITE_BIT;
    break;
  case VK_IMAGE_LAYOUT_RENDERING_LOCAL_READ_KHR:
    *out_stage = VK_PIPELINE_STAGE_2_COLOR_ATTACHMENT_OUTPUT_BIT | VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT;
    *out_access = VK_ACCESS_2_COLOR_ATTACHMENT_READ_BIT | VK_ACCESS_2_COLOR_ATTACHMENT_WRITE_BIT |
                  VK_ACCESS_2_INPUT_ATTACHMENT_READ_BIT;
    break;
  case VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL:
    *out_stage = VK_PIPELINE_STAGE_2_EARLY_FRAGMENT_TESTS_BIT | VK_PIPELINE_STAGE_2_LATE_FRAGMENT_TESTS_BIT;
    *out_access = VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_READ_BIT | VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT;
    break;
  default:
    *out_stage = VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT;
    *out_access = VK_ACCESS_2_MEMORY_READ_BIT | VK_ACCESS_2_MEMORY_WRITE_BIT;
    break;
  }
}

void cmd_transition_image(worker_t *w,
                                 VkCommandBuffer cb,
                                 vk_image_backing_t *bk,
                                 uint32_t base_mip,
                                 uint32_t mip_count,
                                 VkImageLayout new_layout) {
  if (!w || !bk || mip_count == 0u) return;
  VkPipelineStageFlags2 dst_stage = 0ULL;
  VkAccessFlags2 dst_access = 0ULL;
  layout_stage_access(new_layout, &dst_stage, &dst_access);
  bool is_write = (dst_access & KMTL_VK_WRITE_ACCESS_MASK) != 0ULL;
  vk_barrier_batch_t batch;
  vk_barrier_batch_init(&batch);
  vk_barrier_image_access(w, cb, &batch, bk, base_mip, mip_count, new_layout,
                          dst_stage, dst_access, is_write, 0ULL, false);
  vk_barrier_batch_flush(w, cb, &batch);
}

VkImageView get_or_create_attachment_view(worker_t *w,
                                                 const vk_texture_t *tex,
                                                 uint32_t level,
                                                 uint32_t slice,
                                                 uint32_t depth_plane,
                                                 uint32_t layer_count,
                                                 VkImageAspectFlags aspect,
                                                 vk_cmd_slot_t *slot) {
  if (!tex || !tex->backing) return VK_NULL_HANDLE;
  if (layer_count == 0u) layer_count = 1u;
  uint32_t abs_mip = 0u;
  uint32_t abs_layer = 0u;
  if (!kido_vk_validate_attachment_coords(tex->mtl_texture_type, tex->mip_levels, tex->total_slices,
                                            tex->depth, tex->base_level, tex->base_slice,
                                            tex->backing->mip_levels, tex->backing->array_layers,
                                            tex->backing->depth, level, slice, depth_plane,
                                            &abs_mip, &abs_layer)) {
    return VK_NULL_HANDLE;
  }
  if (layer_count > 1u) {
    if (tex->mtl_texture_type == 7u) {
      uint32_t view_mip_d = (level < 32u) ? (tex->depth >> level) : 0u;
      if (view_mip_d == 0u) view_mip_d = 1u;
      uint32_t bk_mip_d = tex->backing->depth >> abs_mip;
      if (bk_mip_d == 0u) bk_mip_d = 1u;
      if (layer_count > view_mip_d - depth_plane || layer_count > bk_mip_d - abs_layer) {
        return VK_NULL_HANDLE;
      }
    } else {
      if (layer_count > tex->total_slices - slice ||
          layer_count > tex->backing->array_layers - abs_layer) {
        return VK_NULL_HANDLE;
      }
    }
  }

  if (layer_count == 1u && abs_mip == 0 && abs_layer == 0 && tex->backing->mip_levels == 1 &&
      tex->backing->array_layers == 1 && tex->backing->depth == 1 &&
      tex->view_type == VK_IMAGE_VIEW_TYPE_2D && aspect == tex->pixfmt.aspect_mask &&
      tex->attach_view != VK_NULL_HANDLE) {
    return tex->attach_view;
  }

  VkImageViewType att_vtype =
      (tex->mtl_texture_type == 0u || tex->mtl_texture_type == 1u)
          ? ((layer_count > 1u) ? VK_IMAGE_VIEW_TYPE_1D_ARRAY : VK_IMAGE_VIEW_TYPE_1D)
          : ((layer_count > 1u) ? VK_IMAGE_VIEW_TYPE_2D_ARRAY : VK_IMAGE_VIEW_TYPE_2D);
  /* Vulkan requires identity component swizzle on all render pass attachment views. */
  VkComponentMapping identity_swizzle = {
      .r = VK_COMPONENT_SWIZZLE_IDENTITY,
      .g = VK_COMPONENT_SWIZZLE_IDENTITY,
      .b = VK_COMPONENT_SWIZZLE_IDENTITY,
      .a = VK_COMPONENT_SWIZZLE_IDENTITY,
  };
  VkImageViewCreateInfo ivci = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
      .image = tex->backing->image,
      .viewType = att_vtype,
      .format = tex->pixfmt.vk_format,
      .components = identity_swizzle,
      .subresourceRange = {
          .aspectMask = aspect,
          .baseMipLevel = abs_mip,
          .levelCount = 1,
          .baseArrayLayer = abs_layer,
          .layerCount = layer_count,
      },
  };
  VkImageView view = VK_NULL_HANDLE;
  if (vkCreateImageView(w->device, &ivci, NULL, &view) != VK_SUCCESS) return VK_NULL_HANDLE;
  if (!slot_push_deferred_view(slot, view)) {
    vkDestroyImageView(w->device, view, NULL);
    return VK_NULL_HANDLE;
  }
  return view;
}


bool worker_resolve_tex_pixfmt(const worker_t *w,
                                      uint32_t mtl_pixel_format,
                                      bool force_sw_bc,
                                      kido_vk_pixfmt_t *out_vk_pf,
                                      uint32_t *out_sw_bc_mtl_fmt) {
  if (out_sw_bc_mtl_fmt) *out_sw_bc_mtl_fmt = 0u;
  if ((!w->has_texture_compression_bc || force_sw_bc) && kido_bc_is_format(mtl_pixel_format)) {
    uint32_t dec_fmt = kido_bc_decoded_mtl_format(mtl_pixel_format);
    if (!dec_fmt || !kido_vk_map_pixel_format(dec_fmt, w->fallback_d32s8, out_vk_pf)) {
      return false;
    }
    if (out_sw_bc_mtl_fmt) *out_sw_bc_mtl_fmt = mtl_pixel_format;
    return true;
  }
  return kido_vk_map_pixel_format(mtl_pixel_format, w->fallback_d32s8, out_vk_pf);
}

bool validate_blit_buf_tex_cmd(const vk_buffer_t *buf,
                                      const vk_texture_t *tex,
                                      const struct kmtl_cmd_blit_buf_tex *c,
                                      uint32_t *out_row_len,
                                      uint32_t *out_img_height) {
  if (!buf || !tex || !tex->backing) return false;
  if (tex->sample_count > 1u) return false;
  if (c->w == 0 || c->h == 0 || c->d == 0) return false;
  if (c->level >= tex->mip_levels || c->slice >= tex->total_slices) return false;
  uint32_t mw = tex->width >> c->level;
  uint32_t mh = tex->height >> c->level;
  uint32_t md = tex->depth >> c->level;
  if (mw == 0) mw = 1;
  if (mh == 0) mh = 1;
  if (md == 0) md = 1;
  if (c->ox > mw || c->w > mw - c->ox || c->oy > mh || c->h > mh - c->oy || c->oz > md || c->d > md - c->oz) {
    return false;
  }
  kido_vk_pixfmt_t sw_bc_pf;
  const kido_vk_pixfmt_t *pf = &tex->pixfmt;
  if (tex->sw_bc_mtl_fmt != 0u) {
    if (!kido_vk_map_pixel_format(tex->sw_bc_mtl_fmt, false, &sw_bc_pf)) return false;
    pf = &sw_bc_pf;
  }
  VkImageAspectFlags aspect = pf->aspect_mask;
  if (pf->is_depth && pf->is_stencil) {
    aspect = (c->options & 2u) ? VK_IMAGE_ASPECT_STENCIL_BIT : VK_IMAGE_ASPECT_DEPTH_BIT;
  }
  uint32_t eff_bpb = kido_vk_aspect_block_bytes(pf, aspect);
  if (pf->block_w == 0 || pf->block_h == 0 || eff_bpb == 0) return false;
  if ((c->ox % pf->block_w) != 0 || (c->oy % pf->block_h) != 0) return false;
  if (pf->block_w > 1u || pf->block_h > 1u) {
    if ((uint64_t)c->ox + (uint64_t)c->w < (uint64_t)mw && (c->w % pf->block_w) != 0u) return false;
    if ((uint64_t)c->oy + (uint64_t)c->h < (uint64_t)mh && (c->h % pf->block_h) != 0u) return false;
  }
  uint64_t off_align = (pf->is_depth || pf->is_stencil) ? 4ULL : (uint64_t)eff_bpb;
  if (off_align > 1ULL && (c->buf_offset % off_align) != 0ULL) return false;
  uint64_t bw = ((uint64_t)c->w + pf->block_w - 1ULL) / pf->block_w;
  uint64_t bh = ((uint64_t)c->h + pf->block_h - 1ULL) / pf->block_h;
  if (bw > UINT64_MAX / eff_bpb) return false;
  uint64_t min_row = bw * eff_bpb;
  uint64_t bpr = c->bytes_per_row ? c->bytes_per_row : min_row;
  if (bpr < min_row || (bpr % eff_bpb) != 0) return false;
  if (bh > UINT64_MAX / bpr) return false;
  uint64_t min_img = bpr * bh;
  uint64_t bpi = c->bytes_per_image ? c->bytes_per_image : min_img;
  if (c->d > 1u && (bpi < min_img || (bpi % bpr) != 0)) return false;

  uint64_t need = min_row;
  if (bh > 1u) {
    uint64_t row_span = (bh - 1ULL) * bpr;
    if (row_span > UINT64_MAX - need) return false;
    need += row_span;
  }
  if (c->d > 1u) {
    if (c->d - 1ULL > UINT64_MAX / bpi) return false;
    uint64_t img_span = (c->d - 1ULL) * bpi;
    if (img_span > UINT64_MAX - need) return false;
    need += img_span;
  }
  if (c->buf_offset > buf->aligned_len || need > buf->aligned_len - c->buf_offset) return false;

  if (out_row_len) {
    if (bpr == min_row) {
      *out_row_len = 0u;
    } else {
      uint64_t rl = (bpr / eff_bpb) * pf->block_w;
      if (rl > UINT32_MAX) return false;
      *out_row_len = (uint32_t)rl;
    }
  }
  if (out_img_height) {
    if (c->d <= 1u || bpi == min_img) {
      *out_img_height = 0u;
    } else {
      uint64_t ih = (bpi / bpr) * pf->block_h;
      if (ih > UINT32_MAX) return false;
      *out_img_height = (uint32_t)ih;
    }
  }
  return true;
}

uint32_t max_mip_levels_for_extent(uint32_t w, uint32_t h, uint32_t d) {
  uint32_t m = w;
  if (h > m) m = h;
  if (d > m) m = d;
  uint32_t levels = 1u;
  while (m > 1u) {
    m >>= 1u;
    levels++;
  }
  return levels;
}

bool zero_clear_image_backing_mips(worker_t *w,
                                          vk_image_backing_t *bk,
                                          uint32_t mip_mask) {
  if (!w || !bk || w->aux_gpu_fault || !w->pfn_cmd_pipeline_barrier2) return false;
  uint32_t valid_mask = (bk->mip_levels >= 16u) ? 0xFFFFu : ((1u << bk->mip_levels) - 1u);
  mip_mask &= valid_mask;
  if (mip_mask == 0u) return true;
  const kido_vk_pixfmt_t *pf = &bk->pixfmt;
  VkImageType img_type = bk->img_type;
  VkImageUsageFlags vk_usage = bk->vk_usage;
  VkCommandBuffer cb = w->aux_cmd_buf;
  VkFence fence = w->aux_fence;

  if (!pf->is_compressed && bk->sample_count == 1u && (vk_usage & VK_IMAGE_USAGE_TRANSFER_DST_BIT) &&
      (!((pf->is_depth || pf->is_stencil) && img_type == VK_IMAGE_TYPE_3D))) {
    vkResetCommandBuffer(cb, 0);
    VkCommandBufferBeginInfo cbbi = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
        .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
    };
    if (vkBeginCommandBuffer(cb, &cbbi) != VK_SUCCESS) return false;
    uint32_t m = 0u;
    while (m < bk->mip_levels) {
      if (!(mip_mask & (1u << m))) { m++; continue; }
      uint32_t run = 1u;
      while (m + run < bk->mip_levels && (mip_mask & (1u << (m + run)))) run++;
      cmd_transition_image(w, cb, bk, m, run, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
      VkImageSubresourceRange rng = {
          .aspectMask = bk->aspect_mask,
          .baseMipLevel = m,
          .levelCount = run,
          .baseArrayLayer = 0u,
          .layerCount = bk->array_layers,
      };
      if (pf->is_depth || pf->is_stencil) {
        VkClearDepthStencilValue zds = {.depth = 0.0f, .stencil = 0u};
        vkCmdClearDepthStencilImage(cb, bk->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &zds, 1u, &rng);
      } else {
        VkClearColorValue zc;
        memset(&zc, 0, sizeof(zc));
        vkCmdClearColorImage(cb, bk->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &zc, 1u, &rng);
      }
      m += run;
    }
    if (!submit_oneshot_sync_cmd(w, cb, fence)) return false;
    bk->needs_clear_mip_mask &= ~mip_mask;
    return true;
  }

  if (pf->is_compressed && bk->sample_count == 1u && (vk_usage & VK_IMAGE_USAGE_TRANSFER_DST_BIT)) {
    if (pf->block_w == 0u || pf->block_h == 0u || pf->block_bytes == 0u) return false;
    uint64_t top_bw = ((uint64_t)bk->width + pf->block_w - 1ULL) / pf->block_w;
    if (top_bw > UINT64_MAX / pf->block_bytes) return false;
    uint64_t top_bpr = top_bw * pf->block_bytes;

    VkBuffer xfer_buf = w->xfer_staging_buf;
    VkDeviceMemory xfer_mem = VK_NULL_HANDLE;
    uint8_t *xfer_ptr = w->xfer_staging_ptr;
    uint64_t slab_bytes = w->slot_staging_bytes;
    bool owned_tmp = false;
    if (top_bpr > slab_bytes) {
      uint64_t alloc_sz = align_up(top_bpr, 4096u);
      void *mapped = NULL;
      if (alloc_sz == 0u || !alloc_host_visible_vk_buffer(w, alloc_sz, &xfer_buf, &xfer_mem, &mapped)) {
        return false;
      }
      xfer_ptr = (uint8_t *)mapped;
      slab_bytes = alloc_sz;
      owned_tmp = true;
    } else {
      memset(xfer_ptr, 0, (size_t)slab_bytes);
    }

    bool ok = true;
    vkResetCommandBuffer(cb, 0);
    VkCommandBufferBeginInfo cbbi = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
        .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
    };
    if (vkBeginCommandBuffer(cb, &cbbi) != VK_SUCCESS) ok = false;
    if (ok) {
      for (uint32_t m = 0; m < bk->mip_levels && ok; m++) {
        if (!(mip_mask & (1u << m))) continue;
        cmd_transition_image(w, cb, bk, m, 1u, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
        uint32_t mw = bk->width >> m; if (!mw) mw = 1u;
        uint32_t mh = bk->height >> m; if (!mh) mh = 1u;
        uint32_t md = (img_type == VK_IMAGE_TYPE_3D) ? (bk->depth >> m) : 1u; if (!md) md = 1u;
        uint64_t bw = ((uint64_t)mw + pf->block_w - 1ULL) / pf->block_w;
        uint64_t bh = ((uint64_t)mh + pf->block_h - 1ULL) / pf->block_h;
        uint64_t bpr = bw * pf->block_bytes;
        uint64_t max_brows = slab_bytes / bpr;
        if (max_brows == 0u) max_brows = 1u;
        for (uint32_t lay = 0; lay < bk->array_layers && ok; lay++) {
          for (uint32_t z = 0; z < md && ok; z++) {
            for (uint64_t brow = 0; brow < bh; ) {
              uint64_t cbr = bh - brow;
              if (cbr > max_brows) cbr = max_brows;
              uint32_t y_off = (uint32_t)(brow * pf->block_h);
              uint64_t y_end = (brow + cbr) * pf->block_h;
              if (y_end > mh) y_end = mh;
              VkBufferImageCopy reg = {
                  .bufferOffset = 0,
                  .bufferRowLength = 0,
                  .bufferImageHeight = 0,
                  .imageSubresource = {
                      .aspectMask = bk->aspect_mask,
                      .mipLevel = m,
                      .baseArrayLayer = lay,
                      .layerCount = 1u,
                  },
                  .imageOffset = {0, (int32_t)y_off, (int32_t)z},
                  .imageExtent = {mw, (uint32_t)(y_end - y_off), 1u},
              };
              vkCmdCopyBufferToImage(cb, xfer_buf, bk->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &reg);
              brow += cbr;
            }
          }
        }
      }
      ok = submit_oneshot_sync_cmd(w, cb, fence);
    }
    if (owned_tmp && (!w->aux_gpu_fault || vkDeviceWaitIdle(w->device) == VK_SUCCESS)) {
      vkUnmapMemory(w->device, xfer_mem);
      vkDestroyBuffer(w->device, xfer_buf, NULL);
      vkFreeMemory(w->device, xfer_mem, NULL);
    }
    if (ok) bk->needs_clear_mip_mask &= ~mip_mask;
    return ok;
  }

  /* Fallback for MSAA or non-transfer-dst renderable attachments via dynamic rendering CLEAR. */
  bool is_ds = pf->is_depth || pf->is_stencil;
  bool can_att = w->has_dynamic_rendering && w->pfn_cmd_begin_rendering && w->pfn_cmd_end_rendering &&
                 img_type != VK_IMAGE_TYPE_3D &&
                 (is_ds ? ((vk_usage & VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT) != 0)
                        : ((vk_usage & VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT) != 0));
  if (!can_att) return false;

  VkImageLayout att_layout = is_ds ? VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL
                                   : VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;
  for (uint32_t m = 0; m < bk->mip_levels; m++) {
    if (!(mip_mask & (1u << m))) continue;
    uint32_t mw = bk->width >> m; if (!mw) mw = 1u;
    uint32_t mh = bk->height >> m; if (!mh) mh = 1u;
    for (uint32_t lay = 0; lay < bk->array_layers; lay++) {
      VkImageViewCreateInfo ivci = {
          .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
          .image = bk->image,
          .viewType = (img_type == VK_IMAGE_TYPE_1D) ? VK_IMAGE_VIEW_TYPE_1D : VK_IMAGE_VIEW_TYPE_2D,
          .format = bk->vk_format,
          .subresourceRange = {
              .aspectMask = bk->aspect_mask,
              .baseMipLevel = m,
              .levelCount = 1u,
              .baseArrayLayer = lay,
              .layerCount = 1u,
          },
      };
      VkImageView view = VK_NULL_HANDLE;
      if (vkCreateImageView(w->device, &ivci, NULL, &view) != VK_SUCCESS) return false;
      vkResetCommandBuffer(cb, 0);
      VkCommandBufferBeginInfo cbbi = {
          .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
          .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
      };
      bool ok = (vkBeginCommandBuffer(cb, &cbbi) == VK_SUCCESS);
      if (ok) {
        if (lay == 0u) cmd_transition_image(w, cb, bk, m, 1u, att_layout);
        VkRenderingAttachmentInfo att = {
            .sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO,
            .imageView = view,
            .imageLayout = att_layout,
            .loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR,
            .storeOp = VK_ATTACHMENT_STORE_OP_STORE,
        };
        VkRenderingInfo ri = {
            .sType = VK_STRUCTURE_TYPE_RENDERING_INFO,
            .renderArea = {{0, 0}, {mw, mh}},
            .layerCount = 1u,
            .colorAttachmentCount = is_ds ? 0u : 1u,
            .pColorAttachments = is_ds ? NULL : &att,
            .pDepthAttachment = pf->is_depth ? &att : NULL,
            .pStencilAttachment = pf->is_stencil ? &att : NULL,
        };
        w->pfn_cmd_begin_rendering(cb, &ri);
        w->pfn_cmd_end_rendering(cb);
        ok = submit_oneshot_sync_cmd(w, cb, fence);
      }
      if (ok || !w->aux_gpu_fault || vkDeviceWaitIdle(w->device) == VK_SUCCESS) {
        vkDestroyImageView(w->device, view, NULL);
      }
      if (!ok) return false;
    }
    bk->needs_clear_mip_mask &= ~(1u << m);
  }
  return true;
}

bool zero_clear_image_backing(worker_t *w,
                                     vk_image_backing_t *bk,
                                     const kido_vk_pixfmt_t *pf,
                                     VkImageType img_type,
                                     VkImageUsageFlags vk_usage) {
  if (!w || !bk || !pf) return false;
  bk->pixfmt = *pf;
  bk->img_type = img_type;
  bk->vk_usage = vk_usage;
  uint32_t all_mips = (bk->mip_levels >= 16u) ? 0xFFFFu : ((1u << bk->mip_levels) - 1u);
  return zero_clear_image_backing_mips(w, bk, all_mips);
}

bool backing_region_covers_full_mip(const vk_image_backing_t *bk,
                                           uint32_t mip,
                                           uint32_t x,
                                           uint32_t y,
                                           uint32_t z,
                                           uint32_t rw,
                                           uint32_t rh,
                                           uint32_t rd,
                                           uint32_t base_layer,
                                           uint32_t layer_count,
                                           VkImageAspectFlags covered_aspects) {
  if (!bk || mip >= bk->mip_levels) return false;
  if ((covered_aspects & bk->aspect_mask) != bk->aspect_mask) return false;
  uint32_t mw = bk->width >> mip; if (!mw) mw = 1u;
  uint32_t mh = bk->height >> mip; if (!mh) mh = 1u;
  uint32_t md = (bk->img_type == VK_IMAGE_TYPE_3D) ? (bk->depth >> mip) : 1u;
  if (!md) md = 1u;
  if (x != 0u || y != 0u || z != 0u) return false;
  if (rw != mw || rh != mh || rd != md) return false;
  if (bk->img_type != VK_IMAGE_TYPE_3D) {
    if (base_layer != 0u || layer_count != bk->array_layers) return false;
  }
  return true;
}

bool cmd_ensure_backing_cleared(worker_t *w,
                                       VkCommandBuffer cb,
                                       vk_image_backing_t *bk,
                                       uint32_t base_mip,
                                       uint32_t mip_count,
                                       vk_cmd_slot_t *slot) {
  if (!w || !bk || mip_count == 0u || bk->needs_clear_mip_mask == 0u) return true;
  if (base_mip >= bk->mip_levels || base_mip >= 16u) return true;
  if (mip_count > bk->mip_levels - base_mip) mip_count = bk->mip_levels - base_mip;
  if (base_mip + mip_count > 16u) mip_count = 16u - base_mip;
  uint32_t range_mask = (((1u << mip_count) - 1u) << base_mip);
  uint32_t mask = bk->needs_clear_mip_mask & range_mask;
  if (mask == 0u) return true;

  const kido_vk_pixfmt_t *pf = &bk->pixfmt;
  if (!pf->is_compressed && bk->sample_count == 1u && (bk->vk_usage & VK_IMAGE_USAGE_TRANSFER_DST_BIT) &&
      (!((pf->is_depth || pf->is_stencil) && bk->img_type == VK_IMAGE_TYPE_3D))) {
    uint32_t m = base_mip;
    uint32_t end = base_mip + mip_count;
    while (m < end) {
      if (!(mask & (1u << m))) { m++; continue; }
      uint32_t run = 1u;
      while (m + run < end && (mask & (1u << (m + run)))) run++;
      cmd_transition_image(w, cb, bk, m, run, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
      VkImageSubresourceRange rng = {
          .aspectMask = bk->aspect_mask,
          .baseMipLevel = m,
          .levelCount = run,
          .baseArrayLayer = 0u,
          .layerCount = bk->array_layers,
      };
      if (pf->is_depth || pf->is_stencil) {
        VkClearDepthStencilValue zds = {.depth = 0.0f, .stencil = 0u};
        vkCmdClearDepthStencilImage(cb, bk->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &zds, 1u, &rng);
      } else {
        VkClearColorValue zc;
        memset(&zc, 0, sizeof(zc));
        vkCmdClearColorImage(cb, bk->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &zc, 1u, &rng);
      }
      for (uint32_t k = 0; k < run; k++) bk->needs_clear_mip_mask &= ~(1u << (m + k));
      m += run;
    }
    return true;
  }

  /* Inline dynamic rendering clear for MSAA or non-transfer-dst renderable attachments. */
  bool is_ds = pf->is_depth || pf->is_stencil;
  bool can_att = slot != NULL && w->has_dynamic_rendering && w->pfn_cmd_begin_rendering &&
                 w->pfn_cmd_end_rendering && bk->img_type != VK_IMAGE_TYPE_3D &&
                 (is_ds ? ((bk->vk_usage & VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT) != 0)
                        : ((bk->vk_usage & VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT) != 0));
  if (can_att) {
    VkImageLayout att_layout = is_ds ? VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL
                                     : VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;
    VkImageViewType vtype = (bk->img_type == VK_IMAGE_TYPE_1D)
                                ? ((bk->array_layers > 1u) ? VK_IMAGE_VIEW_TYPE_1D_ARRAY : VK_IMAGE_VIEW_TYPE_1D)
                                : ((bk->array_layers > 1u) ? VK_IMAGE_VIEW_TYPE_2D_ARRAY : VK_IMAGE_VIEW_TYPE_2D);
    for (uint32_t m = base_mip; m < base_mip + mip_count; m++) {
      if (!(mask & (1u << m))) continue;
      uint32_t mw = bk->width >> m; if (!mw) mw = 1u;
      uint32_t mh = bk->height >> m; if (!mh) mh = 1u;
      VkImageViewCreateInfo ivci = {
          .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
          .image = bk->image,
          .viewType = vtype,
          .format = bk->vk_format,
          .subresourceRange = {
              .aspectMask = bk->aspect_mask,
              .baseMipLevel = m,
              .levelCount = 1u,
              .baseArrayLayer = 0u,
              .layerCount = bk->array_layers,
          },
      };
      VkImageView view = VK_NULL_HANDLE;
      if (vkCreateImageView(w->device, &ivci, NULL, &view) != VK_SUCCESS) return false;
      if (!slot_push_deferred_view(slot, view)) {
        vkDestroyImageView(w->device, view, NULL);
        return false;
      }
      cmd_transition_image(w, cb, bk, m, 1u, att_layout);
      VkRenderingAttachmentInfo att = {
          .sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO,
          .imageView = view,
          .imageLayout = att_layout,
          .loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR,
          .storeOp = VK_ATTACHMENT_STORE_OP_STORE,
      };
      VkRenderingInfo ri = {
          .sType = VK_STRUCTURE_TYPE_RENDERING_INFO,
          .renderArea = {{0, 0}, {mw, mh}},
          .layerCount = bk->array_layers,
          .colorAttachmentCount = is_ds ? 0u : 1u,
          .pColorAttachments = is_ds ? NULL : &att,
          .pDepthAttachment = pf->is_depth ? &att : NULL,
          .pStencilAttachment = pf->is_stencil ? &att : NULL,
      };
      w->pfn_cmd_begin_rendering(cb, &ri);
      w->pfn_cmd_end_rendering(cb);
      bk->needs_clear_mip_mask &= ~(1u << m);
    }
    return true;
  }

  /* Rare fallback (e.g. reading an uninitialized compressed texture before first upload):
     clear only the requested uncleared mips via aux one-shot command buffer before cb submits. */
  return zero_clear_image_backing_mips(w, bk, mask);
}

bool ensure_backing_cleared_aux(worker_t *w,
                                       vk_image_backing_t *bk,
                                       uint32_t base_mip,
                                       uint32_t mip_count) {
  if (!w || !bk || mip_count == 0u || bk->needs_clear_mip_mask == 0u) return true;
  if (base_mip >= bk->mip_levels || base_mip >= 16u) return true;
  if (mip_count > bk->mip_levels - base_mip) mip_count = bk->mip_levels - base_mip;
  if (base_mip + mip_count > 16u) mip_count = 16u - base_mip;
  uint32_t mask = bk->needs_clear_mip_mask & (((1u << mip_count) - 1u) << base_mip);
  if (mask == 0u) return true;
  return zero_clear_image_backing_mips(w, bk, mask);
}

bool create_ycbcr_plane1_backing(worker_t *w,
                                        vk_image_backing_t *plane0_bk,
                                        const kido_vk_pixfmt_t *pf,
                                        uint32_t width,
                                        uint32_t height,
                                        int32_t *err_code_out,
                                        const char **err_msg_out,
                                        bool *fatal_out) {
  *fatal_out = false;
  uint32_t p1_w = (width + 1u) / 2u;
  uint32_t p1_h = (height + 1u) / 2u;
  VkImageCreateInfo p1_ici = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
      .imageType = VK_IMAGE_TYPE_2D,
      .format = pf->plane1_vk_format,
      .extent = {p1_w, p1_h, 1u},
      .mipLevels = 1u,
      .arrayLayers = 1u,
      .samples = VK_SAMPLE_COUNT_1_BIT,
      .tiling = VK_IMAGE_TILING_OPTIMAL,
      .usage = VK_IMAGE_USAGE_TRANSFER_SRC_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT |
               VK_IMAGE_USAGE_SAMPLED_BIT,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
      .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
  };
  VkImage p1_img = VK_NULL_HANDLE;
  if (vkCreateImage(w->device, &p1_ici, NULL, &p1_img) != VK_SUCCESS) {
    *err_code_out = KMTL_ERR_NOMEM;
    *err_msg_out = "vkCreateImage(YCbCr plane 1) failed";
    return false;
  }
  VkMemoryRequirements p1_mr;
  vkGetImageMemoryRequirements(w->device, p1_img, &p1_mr);
  if (!vram_budget_allows(w, p1_mr.size)) {
    vkDestroyImage(w->device, p1_img, NULL);
    *err_code_out = KMTL_ERR_NOMEM;
    *err_msg_out = "GPU VRAM quota exhausted for YCbCr plane 1";
    return false;
  }
  int p1_mt = find_memory_type(&w->mem_props, p1_mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
  if (p1_mt < 0) p1_mt = find_memory_type(&w->mem_props, p1_mr.memoryTypeBits, 0);
  VkDeviceMemory p1_mem = VK_NULL_HANDLE;
  VkMemoryAllocateInfo p1_mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .allocationSize = p1_mr.size,
      .memoryTypeIndex = (uint32_t)(p1_mt >= 0 ? p1_mt : 0),
  };
  if (p1_mt < 0 || vkAllocateMemory(w->device, &p1_mai, NULL, &p1_mem) != VK_SUCCESS ||
      vkBindImageMemory(w->device, p1_img, p1_mem, 0) != VK_SUCCESS) {
    if (p1_mem) vkFreeMemory(w->device, p1_mem, NULL);
    vkDestroyImage(w->device, p1_img, NULL);
    *err_code_out = KMTL_ERR_NOMEM;
    *err_msg_out = "failed allocating YCbCr plane 1 memory";
    return false;
  }
  vk_image_backing_t *p1_bk = calloc(1, sizeof(*p1_bk));
  if (!p1_bk) {
    vkFreeMemory(w->device, p1_mem, NULL);
    vkDestroyImage(w->device, p1_img, NULL);
    *err_code_out = KMTL_ERR_NOMEM;
    *err_msg_out = "host OOM";
    return false;
  }
  p1_bk->ref_count = 1u;
  p1_bk->image = p1_img;
  p1_bk->memory = p1_mem;
  p1_bk->vk_format = pf->plane1_vk_format;
  p1_bk->img_type = VK_IMAGE_TYPE_2D;
  p1_bk->vk_usage = p1_ici.usage;
  p1_bk->aspect_mask = VK_IMAGE_ASPECT_COLOR_BIT;
  p1_bk->width = p1_w;
  p1_bk->height = p1_h;
  p1_bk->depth = 1u;
  p1_bk->mip_levels = 1u;
  p1_bk->array_layers = 1u;
  p1_bk->sample_count = 1u;
  p1_bk->allocated_bytes = p1_mr.size;
  for (uint32_t m = 0; m < 16u; m++) p1_bk->mip_layouts[m] = VK_IMAGE_LAYOUT_UNDEFINED;
  w->tex_vram_bytes += p1_mr.size;
  plane0_bk->plane1_backing = p1_bk;
  kido_vk_pixfmt_t p1_pf = *pf;
  p1_pf.vk_format = pf->plane1_vk_format;
  p1_pf.block_bytes = pf->plane1_block_bytes;
  p1_bk->pixfmt = p1_pf;
  p1_bk->needs_clear_mip_mask = 1u;
  return true;
}

bool handle_create_texture(worker_t *w,
                                  const struct kmtl_req_hdr *req,
                                  const uint8_t *in_payload,
                                  uint32_t in_len,
                                  uint32_t out_cap) {
  if (!has_client(w, req->client_id)) {
    return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  }
  if (!poll_retire_completed(w)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
    return false;
  }
  if (w->max_textures_per_client > 0) {
    if (count_client_textures(w, req->client_id) >= w->max_textures_per_client && w->slots_in_flight > 0) {
      if (!drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
    }
    if (count_client_textures(w, req->client_id) >= w->max_textures_per_client) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "texture limit reached", out_cap);
    }
  }
  if (in_len != sizeof(struct kmtl_texture_desc)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid texture descriptor size", out_cap);
  }
  struct kmtl_texture_desc td;
  memcpy(&td, in_payload, sizeof(td));

  vk_image_backing_t *bk = NULL;
  kido_vk_pixfmt_t pf;
  VkImageType img_type = VK_IMAGE_TYPE_2D;
  VkImageViewType view_type = VK_IMAGE_VIEW_TYPE_2D;
  uint32_t width = 1, height = 1, depth = 1;
  uint32_t mip_levels = 1, array_length = 1, total_slices = 1, sample_count = 1;
  uint32_t storage_mode = td.storage_mode;
  uint32_t usage = td.usage;
  uint32_t base_level = 0, base_slice = 0;
  uint32_t mtl_pixel_format = td.pixel_format;
  uint32_t mtl_tex_type = td.texture_type;
  uint32_t sw_bc_mtl_fmt = 0u;
  bool is_view = (td.flags & KMTL_TEX_DESC_FLAG_VIEW) != 0;
  bool can_linear_blit = false;
  VkComponentMapping parent_swizzle = {
      .r = VK_COMPONENT_SWIZZLE_IDENTITY,
      .g = VK_COMPONENT_SWIZZLE_IDENTITY,
      .b = VK_COMPONENT_SWIZZLE_IDENTITY,
      .a = VK_COMPONENT_SWIZZLE_IDENTITY,
  };

  if (is_view) {
    vk_texture_t *parent = find_texture(w, td.parent_handle, req->client_id);
    if (!parent || !parent->backing) {
      return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown parent texture handle", out_cap);
    }
    parent_swizzle = parent->swizzle;
    if (parent->pixfmt.is_ycbcr_2p) {
      /* Per-plane view of a 2-plane YCbCr texture: base_slice 0 = Y plane, base_slice 1 = CbCr plane. */
      if (td.base_slice > 1u || td.slice_count != 1u || td.base_level != 0u || td.level_count != 1u ||
          mtl_tex_type != 2u) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid YCbCr plane texture view range", out_cap);
      }
      bool is_p10 = (parent->mtl_pixel_format == MTL_FMT_YCBCR10_420_2P);
      uint32_t expected_fmt =
          (td.base_slice == 0u) ? (is_p10 ? MTL_FMT_R16_UNORM : MTL_FMT_R8_UNORM)
                                : (is_p10 ? MTL_FMT_RG16_UNORM : MTL_FMT_RG8_UNORM);
      if (mtl_pixel_format == 0u) mtl_pixel_format = expected_fmt;
      if (mtl_pixel_format != expected_fmt ||
          !worker_resolve_tex_pixfmt(w, mtl_pixel_format, false, &pf, &sw_bc_mtl_fmt) ||
          !kido_vk_map_texture_type(mtl_tex_type, &img_type, &view_type)) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "incompatible YCbCr plane view format", out_cap);
      }
      vk_image_backing_t *plane_bk =
          (td.base_slice == 0u) ? parent->backing : parent->backing->plane1_backing;
      if (!plane_bk || plane_bk->ref_count == UINT32_MAX) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "YCbCr plane backing unavailable", out_cap);
      }
      plane_bk->ref_count++;
      bk = plane_bk;
      base_level = 0u;
      base_slice = 0u;
      mip_levels = 1u;
      total_slices = 1u;
      array_length = 1u;
      width = plane_bk->width;
      height = plane_bk->height;
      depth = 1u;
      sample_count = 1u;
      storage_mode = parent->storage_mode;
      usage = parent->usage;
      can_linear_blit = parent->can_linear_blit;
    } else {
    if (mtl_pixel_format == 0) mtl_pixel_format = parent->mtl_pixel_format;
    if (!worker_resolve_tex_pixfmt(w, mtl_pixel_format, parent->sw_bc_mtl_fmt != 0u, &pf, &sw_bc_mtl_fmt) ||
        !kido_vk_map_texture_type(mtl_tex_type, &img_type, &view_type)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "unsupported texture view format or type", out_cap);
    }
    VkImageType par_img_type = VK_IMAGE_TYPE_2D;
    VkImageViewType par_view_type = VK_IMAGE_VIEW_TYPE_2D;
    if (!kido_vk_map_texture_type(parent->mtl_texture_type, &par_img_type, &par_view_type) ||
        img_type != par_img_type) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "incompatible texture view image type", out_cap);
    }
    if (parent->sw_bc_mtl_fmt != 0u || sw_bc_mtl_fmt != 0u) {
      kido_vk_pixfmt_t log_par_pf, log_view_pf;
      if (parent->sw_bc_mtl_fmt == 0u || sw_bc_mtl_fmt == 0u ||
          !kido_vk_map_pixel_format(parent->mtl_pixel_format, w->fallback_d32s8, &log_par_pf) ||
          !kido_vk_map_pixel_format(mtl_pixel_format, w->fallback_d32s8, &log_view_pf) ||
          (log_view_pf.vk_format != log_par_pf.vk_format &&
           ((parent->usage & 0x10u) == 0u ||
            !kido_vk_formats_view_compatible(&log_par_pf, &log_view_pf))) ||
          (pf.vk_format != parent->pixfmt.vk_format &&
           !kido_vk_formats_view_compatible(&parent->pixfmt, &pf))) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "incompatible texture view pixel format", out_cap);
      }
    } else if (pf.vk_format != parent->pixfmt.vk_format &&
        ((parent->usage & 0x10u) == 0u ||
         !kido_vk_formats_view_compatible(&parent->pixfmt, &pf))) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "incompatible texture view pixel format", out_cap);
    }
    if (td.level_count == 0 || td.slice_count == 0 ||
        (uint64_t)td.base_level + td.level_count > parent->mip_levels ||
        (uint64_t)td.base_slice + td.slice_count > parent->total_slices) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid texture view range", out_cap);
    }
    if (view_type == VK_IMAGE_VIEW_TYPE_CUBE &&
        (td.slice_count != 6u || !parent->backing->is_cube_compatible ||
         parent->width != parent->height || parent->sample_count != 1u)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "cube texture view requires cube-compatible 6-slice parent", out_cap);
    }
    if (view_type == VK_IMAGE_VIEW_TYPE_CUBE_ARRAY &&
        (!w->has_image_cube_array || (td.slice_count % 6u) != 0 ||
         !parent->backing->is_cube_compatible || parent->width != parent->height ||
         parent->sample_count != 1u)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid cube array texture view", out_cap);
    }
    bk = parent->backing;
    if (bk->ref_count == UINT32_MAX) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "texture backing reference limit reached", out_cap);
    }
    bk->ref_count++;
    base_level = parent->base_level + td.base_level;
    base_slice = parent->base_slice + td.base_slice;
    mip_levels = td.level_count;
    total_slices = td.slice_count;
    array_length = (mtl_tex_type == 5u || mtl_tex_type == 6u) ? (total_slices / 6u) : total_slices;
    width = parent->width >> td.base_level;
    height = parent->height >> td.base_level;
    depth = parent->depth >> td.base_level;
    if (width == 0) width = 1;
    if (height == 0) height = 1;
    if (depth == 0) depth = 1;
    sample_count = parent->sample_count;
    storage_mode = parent->storage_mode;
    usage = parent->usage;
    can_linear_blit = parent->can_linear_blit;
    }
  } else {
    if (!worker_resolve_tex_pixfmt(w, mtl_pixel_format, false, &pf, &sw_bc_mtl_fmt) ||
        !kido_vk_map_texture_type(mtl_tex_type, &img_type, &view_type)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "unsupported texture format or type", out_cap);
    }
    if (sw_bc_mtl_fmt != 0u && td.sample_count > 1u) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "MSAA unsupported on compressed BC textures", out_cap);
    }
    if (td.width == 0 || td.width > 16384u ||
        td.height == 0 || td.height > 16384u ||
        td.depth == 0 || td.depth > 2048u ||
        td.array_length == 0 || td.array_length > 2048u ||
        td.mipmap_level_count == 0 || td.mipmap_level_count > 16u ||
        td.sample_count == 0 || td.sample_count > 16u ||
        td.storage_mode > KMTL_STORAGE_MODE_MEMORYLESS) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid texture dimensions or storageMode", out_cap);
    }
    VkSampleCountFlagBits vk_samples = VK_SAMPLE_COUNT_1_BIT;
    if (!kido_vk_map_sample_count(td.sample_count, &vk_samples)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "unsupported texture sampleCount", out_cap);
    }
    if (td.sample_count > 1u) {
      VkSampleCountFlags allowed = (pf.is_depth || pf.is_stencil)
                                       ? w->props.limits.framebufferDepthSampleCounts
                                       : w->props.limits.framebufferColorSampleCounts;
      if ((allowed & vk_samples) == 0 || td.mipmap_level_count != 1u) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "unsupported MSAA sampleCount or mipmap count", out_cap);
      }
    }
    if (mtl_tex_type == 6u && !w->has_image_cube_array) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "cube array textures unsupported on this GPU", out_cap);
    }

    width = td.width;
    height = (mtl_tex_type == 0u || mtl_tex_type == 1u) ? 1u : td.height;
    depth = (mtl_tex_type == 7u) ? td.depth : 1u;
    mip_levels = td.mipmap_level_count;
    sample_count = td.sample_count;
    array_length = td.array_length;
    total_slices = (mtl_tex_type == 5u || mtl_tex_type == 6u) ? (td.array_length * 6u) : td.array_length;
    if (mtl_tex_type == 7u) total_slices = 1u;
    if (mip_levels > max_mip_levels_for_extent(width, height, depth)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "mipmapLevelCount exceeds texture dimensions", out_cap);
    }
    if ((mtl_tex_type == 5u || mtl_tex_type == 6u) && (width != height || sample_count != 1u)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "cube texture must be square and single-sample", out_cap);
    }
    if (img_type == VK_IMAGE_TYPE_1D && width > w->props.limits.maxImageDimension1D) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "1D texture exceeds device limit", out_cap);
    }
    if (img_type == VK_IMAGE_TYPE_2D &&
        (width > w->props.limits.maxImageDimension2D || height > w->props.limits.maxImageDimension2D)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "2D texture exceeds device limit", out_cap);
    }
    if ((mtl_tex_type == 5u || mtl_tex_type == 6u) && width > w->props.limits.maxImageDimensionCube) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "cube texture exceeds device limit", out_cap);
    }
    if (img_type == VK_IMAGE_TYPE_3D &&
        (width > w->props.limits.maxImageDimension3D || height > w->props.limits.maxImageDimension3D ||
         depth > w->props.limits.maxImageDimension3D || sample_count != 1u)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "3D texture exceeds device limit", out_cap);
    }
    if (total_slices > w->props.limits.maxImageArrayLayers) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "texture arrayLayers exceeds device limit", out_cap);
    }
    if (usage == 0u) {
      usage = (storage_mode == KMTL_STORAGE_MODE_MEMORYLESS) ? 0x4u : 0x1u;
    }

    VkFormatProperties fp;
    vkGetPhysicalDeviceFormatProperties(w->phys_dev, pf.vk_format, &fp);
    VkFormatFeatureFlags feats = fp.optimalTilingFeatures;
    if (feats == 0) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "pixel format unsupported on Vulkan GPU", out_cap);
    }

    bool is_transient = false;
    VkImageUsageFlags vk_usage = 0;
    bool wants_transient = (storage_mode == KMTL_STORAGE_MODE_MEMORYLESS) &&
                           !pf.is_compressed && sw_bc_mtl_fmt == 0u && !pf.is_ycbcr_2p &&
                           ((usage & (0x1u | 0x2u)) == 0u);
    if (wants_transient) {
      if (pf.is_depth || pf.is_stencil) {
        if (feats & VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT) {
          vk_usage = VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSIENT_ATTACHMENT_BIT;
          is_transient = true;
        }
      } else if (feats & VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT) {
        vk_usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_INPUT_ATTACHMENT_BIT |
                   VK_IMAGE_USAGE_TRANSIENT_ATTACHMENT_BIT;
        is_transient = true;
      }
    }
    if (!is_transient) {
      if (feats & VK_FORMAT_FEATURE_TRANSFER_SRC_BIT) vk_usage |= VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
      if (feats & VK_FORMAT_FEATURE_TRANSFER_DST_BIT) vk_usage |= VK_IMAGE_USAGE_TRANSFER_DST_BIT;
      if (feats & VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT) vk_usage |= VK_IMAGE_USAGE_SAMPLED_BIT;
      if (sw_bc_mtl_fmt != 0u) {
        if ((feats & VK_FORMAT_FEATURE_TRANSFER_DST_BIT) == 0u) {
          return send_err(w->sock_fd, KMTL_ERR_INVAL, "decoded BC backing format lacks transfer dst support", out_cap);
        }
        vk_usage |= VK_IMAGE_USAGE_TRANSFER_DST_BIT;
      } else if (pf.is_depth || pf.is_stencil) {
        if (feats & VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT) {
          vk_usage |= VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT;
        } else if (usage & 0x4u) {
          return send_err(w->sock_fd, KMTL_ERR_INVAL, "depth-stencil format unsupported as attachment", out_cap);
        }
      } else if (!pf.is_compressed) {
        if ((feats & VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT) &&
            (usage == 0u || (usage & 0x4u) || sample_count > 1u)) {
          vk_usage |= VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_INPUT_ATTACHMENT_BIT;
          if (w->has_att_feedback_loop) {
            vk_usage |= VK_IMAGE_USAGE_ATTACHMENT_FEEDBACK_LOOP_BIT_EXT;
          }
        }
      }
      if (sw_bc_mtl_fmt == 0u && (usage & 0x2u) && sample_count == 1u &&
          (feats & VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT)) {
        vk_usage |= VK_IMAGE_USAGE_STORAGE_BIT;
      }
    }
    if (vk_usage == 0) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "no supported Vulkan image usage for texture", out_cap);
    }
    can_linear_blit = !is_transient &&
                      (feats & VK_FORMAT_FEATURE_BLIT_SRC_BIT) &&
                      (feats & VK_FORMAT_FEATURE_BLIT_DST_BIT) &&
                      (feats & VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT);

    VkImageCreateFlags create_flags = 0;
    if (mtl_tex_type == 5u || mtl_tex_type == 6u) create_flags |= VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT;
    if (mtl_tex_type == 7u) create_flags |= VK_IMAGE_CREATE_2D_ARRAY_COMPATIBLE_BIT;
    if (usage & 0x10u) create_flags |= VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT;

    VkImageCreateInfo ici = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
        .flags = create_flags,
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
    if (vkCreateImage(w->device, &ici, NULL, &img) != VK_SUCCESS) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "vkCreateImage failed", out_cap);
    }
    VkMemoryRequirements mr;
    vkGetImageMemoryRequirements(w->device, img, &mr);
    if (!vram_budget_allows(w, mr.size) && w->slots_in_flight > 0) {
      if (!drain_all_inflight(w)) {
        vkDestroyImage(w->device, img, NULL);
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
    }
    if (!vram_budget_allows(w, mr.size)) {
      vkDestroyImage(w->device, img, NULL);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "GPU VRAM memory quota exhausted", out_cap);
    }
    int mtype = -1;
    if (is_transient) {
      mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits,
                               VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT |
                                   VK_MEMORY_PROPERTY_LAZILY_ALLOCATED_BIT);
      if (mtype < 0) {
        mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits,
                                 VK_MEMORY_PROPERTY_LAZILY_ALLOCATED_BIT);
      }
    }
    if (mtype < 0) {
      mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
    }
    if (mtype < 0) mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits, 0);
    if (mtype < 0) {
      vkDestroyImage(w->device, img, NULL);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "no suitable Vulkan memory type for image", out_cap);
    }
    VkMemoryAllocateInfo mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = mr.size,
        .memoryTypeIndex = (uint32_t)mtype,
    };
    VkDeviceMemory mem = VK_NULL_HANDLE;
    if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS) {
      vkDestroyImage(w->device, img, NULL);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "vkAllocateMemory for texture failed", out_cap);
    }
    if (vkBindImageMemory(w->device, img, mem, 0) != VK_SUCCESS) {
      vkFreeMemory(w->device, mem, NULL);
      vkDestroyImage(w->device, img, NULL);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "vkBindImageMemory failed", out_cap);
    }

    bk = calloc(1, sizeof(*bk));
    if (!bk) {
      vkFreeMemory(w->device, mem, NULL);
      vkDestroyImage(w->device, img, NULL);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    bk->ref_count = 1u;
    bk->image = img;
    bk->memory = mem;
    bk->vk_format = pf.vk_format;
    bk->img_type = img_type;
    bk->vk_usage = vk_usage;
    bk->pixfmt = pf;
    bk->is_transient = is_transient;
    bk->is_cube_compatible = (create_flags & VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT) != 0;
    bk->aspect_mask = pf.aspect_mask;
    bk->width = width;
    bk->height = height;
    bk->depth = depth;
    bk->mip_levels = mip_levels;
    bk->array_layers = total_slices;
    bk->sample_count = sample_count;
    bk->allocated_bytes = mr.size;
    bk->sw_bc_mtl_fmt = sw_bc_mtl_fmt;
    bk->create_desc = td;
    for (uint32_t m = 0; m < 16u; m++) bk->mip_layouts[m] = VK_IMAGE_LAYOUT_UNDEFINED;
    /* Defer zero-initialization until first read or partial overwrite to avoid per-create GPU sync stalls. */
    bk->needs_clear_mip_mask =
        is_transient ? 0u : ((mip_levels >= 16u) ? 0xFFFFu : ((1u << mip_levels) - 1u));
    w->tex_vram_bytes += mr.size;

    if (pf.is_ycbcr_2p) {
      if (mtl_tex_type != 2u || sample_count != 1u || mip_levels != 1u) {
        backing_release(w, bk);
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "2-plane YCbCr requires 2D single-sample 1-mip texture", out_cap);
      }
      int32_t p1_err = KMTL_ERR_NOMEM;
      const char *p1_msg = "failed creating YCbCr plane 1";
      bool p1_fatal = false;
      if (!create_ycbcr_plane1_backing(w, bk, &pf, width, height, &p1_err, &p1_msg, &p1_fatal)) {
        if (!p1_fatal || vkDeviceWaitIdle(w->device) == VK_SUCCESS) {
          backing_release(w, bk);
        }
        send_err(w->sock_fd, p1_err, p1_msg, out_cap);
        return !p1_fatal;
      }
    }
  }

  VkComponentMapping swizzle = {
      .r = VK_COMPONENT_SWIZZLE_IDENTITY,
      .g = VK_COMPONENT_SWIZZLE_IDENTITY,
      .b = VK_COMPONENT_SWIZZLE_IDENTITY,
      .a = VK_COMPONENT_SWIZZLE_IDENTITY,
  };
  if (td.flags & KMTL_TEX_DESC_FLAG_SWIZZLE) {
    VkComponentMapping req_sw = {
        .r = kido_vk_map_swizzle(td.swizzle[0]),
        .g = kido_vk_map_swizzle(td.swizzle[1]),
        .b = kido_vk_map_swizzle(td.swizzle[2]),
        .a = kido_vk_map_swizzle(td.swizzle[3]),
    };
    swizzle = is_view ? kido_vk_compose_swizzle(parent_swizzle, req_sw) : req_sw;
  } else if (is_view) {
    swizzle = parent_swizzle;
  } else if (pf.is_a8_swizzle) {
    swizzle.r = VK_COMPONENT_SWIZZLE_ZERO;
    swizzle.g = VK_COMPONENT_SWIZZLE_ZERO;
    swizzle.b = VK_COMPONENT_SWIZZLE_ZERO;
    swizzle.a = VK_COMPONENT_SWIZZLE_R;
  }

  /* Sampled image views on combined depth-stencil must select a single aspect (DEPTH). */
  VkImageAspectFlags sample_aspect = pf.is_depth     ? VK_IMAGE_ASPECT_DEPTH_BIT
                                     : pf.is_stencil ? VK_IMAGE_ASPECT_STENCIL_BIT
                                                     : VK_IMAGE_ASPECT_COLOR_BIT;
  VkImageViewCreateInfo svci = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
      .image = bk->image,
      .viewType = view_type,
      .format = pf.vk_format,
      .components = swizzle,
      .subresourceRange = {
          .aspectMask = sample_aspect,
          .baseMipLevel = base_level,
          .levelCount = mip_levels,
          .baseArrayLayer = base_slice,
          .layerCount = (mtl_tex_type == 7u) ? 1u : total_slices,
      },
  };
  VkImageView sample_view = VK_NULL_HANDLE;
  if (vkCreateImageView(w->device, &svci, NULL, &sample_view) != VK_SUCCESS) {
    backing_release(w, bk);
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "vkCreateImageView failed", out_cap);
  }

  VkImageView attach_view = VK_NULL_HANDLE;
  if (mip_levels == 1u && total_slices == 1u && depth == 1u && view_type == VK_IMAGE_VIEW_TYPE_2D) {
    if (pf.aspect_mask == sample_aspect && kido_vk_swizzle_is_identity(swizzle)) {
      attach_view = sample_view;
    } else {
      VkImageViewCreateInfo avci = svci;
      avci.components = (VkComponentMapping){
          VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY,
          VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY,
      };
      avci.subresourceRange.aspectMask = pf.aspect_mask;
      if (vkCreateImageView(w->device, &avci, NULL, &attach_view) != VK_SUCCESS) {
        vkDestroyImageView(w->device, sample_view, NULL);
        backing_release(w, bk);
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "vkCreateImageView(attach) failed", out_cap);
      }
    }
  }

  size_t idx = w->textures_cap;
  for (size_t i = 0; i < w->textures_cap; i++) {
    if (!w->textures[i].active) { idx = i; break; }
  }
  if (idx == w->textures_cap) {
    size_t ncap = 0u;
    vk_texture_t *nt = (vk_texture_t *)safe_grow_array(w->textures, w->textures_cap, 64u, sizeof(*nt), &ncap, true);
    if (!nt) {
      if (attach_view && attach_view != sample_view) vkDestroyImageView(w->device, attach_view, NULL);
      vkDestroyImageView(w->device, sample_view, NULL);
      backing_release(w, bk);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    w->textures = nt;
    w->textures_cap = ncap;
  }

  uint64_t handle = 0u;
  if (!alloc_handle(w, false, &handle)) {
    if (attach_view && attach_view != sample_view) vkDestroyImageView(w->device, attach_view, NULL);
    vkDestroyImageView(w->device, sample_view, NULL);
    backing_release(w, bk);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "texture handle space exhausted", out_cap);
  }
  vk_texture_t *t = &w->textures[idx];
  memset(t, 0, sizeof(*t));
  t->active = true;
  t->handle = handle;
  t->client_id = req->client_id;
  t->backing = bk;
  t->sample_view = sample_view;
  t->attach_view = attach_view;
  t->mtl_texture_type = mtl_tex_type;
  t->mtl_pixel_format = mtl_pixel_format;
  t->sw_bc_mtl_fmt = sw_bc_mtl_fmt;
  t->pixfmt = pf;
  t->width = width;
  t->height = height;
  t->depth = depth;
  t->mip_levels = mip_levels;
  t->array_length = array_length;
  t->total_slices = total_slices;
  t->sample_count = sample_count;
  t->storage_mode = storage_mode;
  t->usage = usage;
  t->base_level = base_level;
  t->base_slice = base_slice;
  t->view_type = view_type;
  t->swizzle = swizzle;
  t->is_view = is_view;
  t->can_linear_blit = can_linear_blit;
  t->desc = td;

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = handle;
  resp.arg0 = bk->allocated_bytes;
  resp.arg1 = ((uint64_t)mip_levels & 0xFFFFFFFFULL) | (((uint64_t)sample_count & 0xFFFFFFFFULL) << 32);
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool handle_export_iosurface(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  if (!has_client(w, req->client_id)) {
    return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  }
  if (out_cap < sizeof(struct kmtl_iosurface_info)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "output buffer too small for IOSurface info", out_cap);
  }
  vk_texture_t *t = find_texture(w, req->handle, req->client_id);
  if (!t || !t->backing) {
    return send_err(w->sock_fd, KMTL_ERR_INVALID_HANDLE, "unknown texture handle for IOSurface export", out_cap);
  }
  if (texture_owned_by_surface(w, req->handle)) {
    return send_err(w->sock_fd, KMTL_ERR_PERM, "swapchain textures cannot be exported as IOSurface", out_cap);
  }
  if (t->storage_mode == KMTL_STORAGE_MODE_MEMORYLESS || t->backing->is_transient) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "memoryless textures cannot be exported as IOSurface", out_cap);
  }
  if (!w->iosurfaces.initialized &&
      !kido_vk_iosurf_table_init(&w->iosurfaces, KMTL_MAX_IOSURF_GLOBAL, KMTL_MAX_IOSURF_CLIENT)) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "IOSurface registry init failed", out_cap);
  }

  kido_vk_iosurf_meta_t meta;
  memset(&meta, 0, sizeof(meta));
  meta.width = t->width;
  meta.height = t->height;
  meta.depth = t->depth;
  meta.mip_levels = t->mip_levels;
  meta.sample_count = t->sample_count;
  meta.array_length = t->array_length;
  meta.pixel_format = t->mtl_pixel_format;
  meta.bytes_per_row = kido_vk_iosurf_compute_bpr(
      t->width, t->pixfmt.block_w, t->pixfmt.block_bytes, (uint32_t)req->arg1);
  meta.texture_type = t->mtl_texture_type;
  meta.storage_mode = t->storage_mode;
  meta.usage = t->usage;
  meta.flags = (uint32_t)req->arg0;
  meta.sw_bc_mtl_fmt = t->sw_bc_mtl_fmt;
  meta.has_swizzle = (t->desc.flags & KMTL_TEX_DESC_FLAG_SWIZZLE) != 0u;
  memcpy(meta.swizzle, t->desc.swizzle, sizeof(meta.swizzle));
  meta.can_linear_blit = t->can_linear_blit;

  kido_vk_iosurf_entry_t *entry = NULL;
  bool took_ref = false;
  int32_t st = kido_vk_iosurf_export(&w->iosurfaces, req->handle, req->client_id, t->backing, &meta,
                                     &entry, &took_ref);
  if (st != KMTL_OK || !entry) {
    return send_err(w->sock_fd, st != KMTL_OK ? st : KMTL_ERR_NOMEM, "IOSurface export failed", out_cap);
  }
  if (took_ref) {
    t->backing->ref_count++;
  }
  t->is_iosurface = true;

  struct kmtl_iosurface_info info;
  kido_vk_iosurf_fill_info(entry, &info);
  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = req->handle;
  resp.arg0 = ((uint64_t)info.width & 0xFFFFFFFFULL) | (((uint64_t)info.height & 0xFFFFFFFFULL) << 32);
  resp.arg1 = ((uint64_t)info.pixel_format & 0xFFFFFFFFULL) |
              (((uint64_t)info.bytes_per_row & 0xFFFFFFFFULL) << 32);
  return send_resp(w->sock_fd, resp, &info, (uint32_t)sizeof(info), out_cap);
}

bool handle_import_iosurface(worker_t *w,
                             const struct kmtl_req_hdr *req,
                             const uint8_t *in_payload,
                             uint32_t in_len,
                             uint32_t out_cap) {
  if (!has_client(w, req->client_id)) {
    return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  }
  if (!in_payload || in_len != sizeof(struct kmtl_iosurface_import_req)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid IOSurface import request size", out_cap);
  }
  if (!poll_retire_completed(w)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
    return false;
  }
  if (w->max_textures_per_client > 0u &&
      count_client_textures(w, req->client_id) >= w->max_textures_per_client) {
    if (w->slots_in_flight > 0u && !drain_all_inflight(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
    if (count_client_textures(w, req->client_id) >= w->max_textures_per_client) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "texture quota reached", out_cap);
    }
  }
  if (!w->iosurfaces.initialized) {
    return send_err(w->sock_fd, KMTL_ERR_INVALID_HANDLE, "unknown IOSurface token", out_cap);
  }
  if (w->iosurfaces.max_per_client > 0u &&
      kido_vk_iosurf_count_client(&w->iosurfaces, req->client_id) >= w->iosurfaces.max_per_client) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "IOSurface per-client quota reached", out_cap);
  }

  struct kmtl_iosurface_import_req ir;
  memcpy(&ir, in_payload, sizeof(ir));
  kido_vk_iosurf_entry_t *entry = kido_vk_iosurf_lookup_token(&w->iosurfaces, ir.token);
  if (!entry || !entry->backing) {
    return send_err(w->sock_fd, KMTL_ERR_INVALID_HANDLE, "unknown IOSurface token", out_cap);
  }

  vk_image_backing_t *bk = (vk_image_backing_t *)entry->backing;
  uint32_t mtl_tex_type = entry->meta.texture_type;
  uint32_t array_len = entry->meta.array_length ? entry->meta.array_length : 1u;
  uint32_t total_slices = bk->array_layers ? bk->array_layers : 1u;
  VkImageType img_type = VK_IMAGE_TYPE_2D;
  VkImageViewType view_type = VK_IMAGE_VIEW_TYPE_2D;
  if (!kido_vk_map_texture_type(mtl_tex_type, &img_type, &view_type)) {
    view_type = VK_IMAGE_VIEW_TYPE_2D;
  }

  VkComponentMapping swizzle = {
      VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY,
      VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY,
  };
  if (entry->meta.has_swizzle) {
    swizzle.r = kido_vk_map_swizzle(entry->meta.swizzle[0]);
    swizzle.g = kido_vk_map_swizzle(entry->meta.swizzle[1]);
    swizzle.b = kido_vk_map_swizzle(entry->meta.swizzle[2]);
    swizzle.a = kido_vk_map_swizzle(entry->meta.swizzle[3]);
  } else if (bk->pixfmt.is_a8_swizzle) {
    swizzle.r = VK_COMPONENT_SWIZZLE_ZERO;
    swizzle.g = VK_COMPONENT_SWIZZLE_ZERO;
    swizzle.b = VK_COMPONENT_SWIZZLE_ZERO;
    swizzle.a = VK_COMPONENT_SWIZZLE_R;
  }

  VkImageAspectFlags sample_aspect = bk->pixfmt.is_depth     ? VK_IMAGE_ASPECT_DEPTH_BIT
                                     : bk->pixfmt.is_stencil ? VK_IMAGE_ASPECT_STENCIL_BIT
                                                             : VK_IMAGE_ASPECT_COLOR_BIT;
  VkImageViewCreateInfo svci = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
      .image = bk->image,
      .viewType = view_type,
      .format = bk->vk_format,
      .components = swizzle,
      .subresourceRange = {
          .aspectMask = sample_aspect,
          .baseMipLevel = 0u,
          .levelCount = bk->mip_levels,
          .baseArrayLayer = 0u,
          .layerCount = (mtl_tex_type == 7u) ? 1u : total_slices,
      },
  };
  VkImageView sample_view = VK_NULL_HANDLE;
  if (vkCreateImageView(w->device, &svci, NULL, &sample_view) != VK_SUCCESS) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "vkCreateImageView failed on IOSurface import", out_cap);
  }

  VkImageView attach_view = VK_NULL_HANDLE;
  if (bk->mip_levels == 1u && total_slices == 1u && bk->depth == 1u && view_type == VK_IMAGE_VIEW_TYPE_2D) {
    if (bk->aspect_mask == sample_aspect && kido_vk_swizzle_is_identity(swizzle)) {
      attach_view = sample_view;
    } else {
      VkImageViewCreateInfo avci = svci;
      avci.components = (VkComponentMapping){
          VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY,
          VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY,
      };
      avci.subresourceRange.aspectMask = bk->aspect_mask;
      if (vkCreateImageView(w->device, &avci, NULL, &attach_view) != VK_SUCCESS) {
        vkDestroyImageView(w->device, sample_view, NULL);
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "vkCreateImageView(attach) failed on IOSurface import", out_cap);
      }
    }
  }

  size_t idx = w->textures_cap;
  for (size_t i = 0u; i < w->textures_cap; i++) {
    if (!w->textures[i].active) { idx = i; break; }
  }
  if (idx == w->textures_cap) {
    size_t ncap = 0u;
    vk_texture_t *nt =
        (vk_texture_t *)safe_grow_array(w->textures, w->textures_cap, 64u, sizeof(*nt), &ncap, true);
    if (!nt) {
      if (attach_view && attach_view != sample_view) vkDestroyImageView(w->device, attach_view, NULL);
      vkDestroyImageView(w->device, sample_view, NULL);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    w->textures = nt;
    w->textures_cap = ncap;
  }

  uint64_t new_handle = 0u;
  if (!alloc_handle(w, false, &new_handle)) {
    if (attach_view && attach_view != sample_view) vkDestroyImageView(w->device, attach_view, NULL);
    vkDestroyImageView(w->device, sample_view, NULL);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "texture handle space exhausted", out_cap);
  }

  int32_t ast = kido_vk_iosurf_attach_holder(&w->iosurfaces, entry, new_handle, req->client_id);
  if (ast != KMTL_OK) {
    if (attach_view && attach_view != sample_view) vkDestroyImageView(w->device, attach_view, NULL);
    vkDestroyImageView(w->device, sample_view, NULL);
    return send_err(w->sock_fd, ast, "IOSurface import holder attach failed", out_cap);
  }

  bk->ref_count++;
  vk_texture_t *t = &w->textures[idx];
  memset(t, 0, sizeof(*t));
  t->active = true;
  t->handle = new_handle;
  t->client_id = req->client_id;
  t->backing = bk;
  t->sample_view = sample_view;
  t->attach_view = attach_view;
  t->mtl_texture_type = mtl_tex_type;
  t->mtl_pixel_format = entry->meta.pixel_format;
  t->sw_bc_mtl_fmt = entry->meta.sw_bc_mtl_fmt;
  t->pixfmt = bk->pixfmt;
  t->width = bk->width;
  t->height = bk->height;
  t->depth = bk->depth;
  t->mip_levels = bk->mip_levels;
  t->array_length = array_len;
  t->total_slices = total_slices;
  t->sample_count = bk->sample_count;
  t->storage_mode = entry->meta.storage_mode;
  t->usage = ir.usage_override ? (entry->meta.usage | ir.usage_override) : entry->meta.usage;
  t->base_level = 0u;
  t->base_slice = 0u;
  t->view_type = view_type;
  t->swizzle = swizzle;
  t->is_view = false;
  t->is_iosurface = true;
  t->can_linear_blit = entry->meta.can_linear_blit;
  t->desc = bk->create_desc;

  struct kmtl_iosurface_info info;
  kido_vk_iosurf_fill_info(entry, &info);
  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = new_handle;
  resp.arg0 = bk->allocated_bytes;
  resp.arg1 = ((uint64_t)bk->mip_levels & 0xFFFFFFFFULL) |
              (((uint64_t)bk->sample_count & 0xFFFFFFFFULL) << 32);
  if (out_cap >= sizeof(info)) {
    return send_resp(w->sock_fd, resp, &info, (uint32_t)sizeof(info), out_cap);
  }
  return send_resp(w->sock_fd, resp, NULL, 0u, out_cap);
}

bool handle_destroy_texture(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  vk_texture_t *t = find_texture(w, req->handle, req->client_id);
  if (!t) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown texture handle", out_cap);
  destroy_texture_slot(w, t);
  struct kmtl_resp_hdr resp = {0};
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool handle_texture_transfer(worker_t *w,
                                    const struct kmtl_req_hdr *req,
                                    const uint8_t *in_payload,
                                    uint32_t in_len,
                                    uint32_t out_cap,
                                    bool is_upload) {
  vk_texture_t *t = find_texture(w, req->handle, req->client_id);
  if (!t || !t->backing) {
    return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown texture handle", out_cap);
  }
  if (t->storage_mode == KMTL_STORAGE_MODE_MEMORYLESS || t->backing->is_transient ||
      (t->storage_mode == KMTL_STORAGE_MODE_PRIVATE && !(is_upload && t->is_iosurface))) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL,
                    "texture CPU transfer is not permitted on private or memoryless textures", out_cap);
  }
  if (t->sample_count > 1u) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "texture CPU transfer not supported on MSAA textures", out_cap);
  }
  if (is_upload) {
    if (in_len < sizeof(struct kmtl_tex_region_req) || in_len > KMTL_MAX_IN_PAYLOAD) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid replaceRegion payload size", out_cap);
    }
  } else {
    if (in_len != sizeof(struct kmtl_tex_region_req)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid getBytes request size", out_cap);
    }
  }
  struct kmtl_tex_region_req rr;
  memcpy(&rr, in_payload, sizeof(rr));

  if (t->sw_bc_mtl_fmt != 0u) {
    if (!is_upload) {
      return send_err(w->sock_fd, KMTL_ERR_UNSUPP,
                      "getBytes is not supported on software-decoded BC textures", out_cap);
    }
    kido_vk_pixfmt_t bc_pf;
    if (!kido_vk_map_pixel_format(t->sw_bc_mtl_fmt, false, &bc_pf)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid software BC format", out_cap);
    }
    uint64_t bc_min_row = 0ULL;
    uint64_t avail = (uint64_t)in_len - sizeof(rr);
    if (rr.data_len > avail ||
        !kido_vk_validate_tex_region(t->width, t->height, t->depth, t->mip_levels, t->total_slices,
                                     &bc_pf, &rr, rr.data_len, &bc_min_row)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "replaceRegion bounds exceed BC texture or payload", out_cap);
    }
    if (w->slots_in_flight > 0 && !drain_all_inflight(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
    t = find_texture(w, req->handle, req->client_id);
    if (!t || !t->backing) {
      return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown texture handle", out_cap);
    }
    uint32_t dec_px_b = kido_bc_decoded_pixel_bytes(t->sw_bc_mtl_fmt);
    if (dec_px_b == 0u || (uint64_t)rr.width > UINT64_MAX / dec_px_b) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "software BC decoded row overflow", out_cap);
    }
    uint64_t dec_row = (uint64_t)rr.width * dec_px_b;
    if (dec_row > UINT64_MAX / 4ULL || (uint64_t)rr.height > UINT64_MAX / dec_row) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "software BC decoded image overflow", out_cap);
    }
    uint64_t dec_img = dec_row * (uint64_t)rr.height;
    if ((uint64_t)rr.depth > UINT64_MAX / dec_img) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "software BC decoded volume overflow", out_cap);
    }
    uint64_t dec_total = dec_img * (uint64_t)rr.depth;
    uint64_t dec_brow_bytes = dec_row * 4ULL;
    uint64_t bc_bh = ((uint64_t)rr.height + 3ULL) / 4ULL;
    uint64_t bc_bpr = rr.bytes_per_row ? rr.bytes_per_row : bc_min_row;
    uint64_t bc_bpi = rr.bytes_per_image ? rr.bytes_per_image : (bc_bpr * bc_bh);
    const uint8_t *bc_src = in_payload + sizeof(rr);

    VkBuffer xfer_buf = w->xfer_staging_buf;
    VkDeviceMemory xfer_mem = VK_NULL_HANDLE;
    uint8_t *xfer_ptr = w->xfer_staging_ptr;
    uint64_t slab_cap = w->slot_staging_bytes;
    bool owned_tmp = false;
    if (dec_brow_bytes > slab_cap) {
      uint64_t tmp_alloc = align_up(dec_brow_bytes, 4096u);
      if (tmp_alloc == 0ULL || !vram_budget_allows(w, tmp_alloc)) {
        return send_err(w->sock_fd, KMTL_ERR_NOMEM, "software BC staging buffer exceeds VRAM quota", out_cap);
      }
      void *mapped = NULL;
      if (!alloc_host_visible_vk_buffer(w, tmp_alloc, &xfer_buf, &xfer_mem, &mapped)) {
        return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed to allocate software BC staging buffer", out_cap);
      }
      xfer_ptr = (uint8_t *)mapped;
      slab_cap = tmp_alloc;
      owned_tmp = true;
    }

    uint32_t abs_mip = t->base_level + rr.mipmap_level;
    uint32_t abs_slice = (t->mtl_texture_type == 7u) ? 0u : (t->base_slice + rr.slice);
    bool sw_bc_full_mip = backing_region_covers_full_mip(
        t->backing, abs_mip, rr.x, rr.y, rr.z, rr.width, rr.height, rr.depth, abs_slice, 1u,
        VK_IMAGE_ASPECT_COLOR_BIT);
    VkCommandBuffer cb = w->aux_cmd_buf;
    VkFence fence = w->aux_fence;
    uint64_t max_touched = 0ULL;
    bool ok = true;

    if (sw_bc_full_mip) {
      t->backing->needs_clear_mip_mask &= ~(1u << abs_mip);
    } else if (dec_total > slab_cap) {
      ok = ensure_backing_cleared_aux(w, t->backing, abs_mip, 1u);
    }

    if (ok && dec_total <= slab_cap) {
      if (!kido_bc_decode_region(t->sw_bc_mtl_fmt, bc_src, (size_t)rr.data_len, bc_bpr, bc_bpi,
                                 xfer_ptr, (size_t)dec_total, dec_row, dec_img,
                                 rr.width, rr.height, rr.depth)) {
        if (owned_tmp) {
          vkUnmapMemory(w->device, xfer_mem);
          vkDestroyBuffer(w->device, xfer_buf, NULL);
          vkFreeMemory(w->device, xfer_mem, NULL);
        }
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "software BC decode failed", out_cap);
      }
      max_touched = dec_total;
      vkResetCommandBuffer(cb, 0);
      VkCommandBufferBeginInfo cbbi = {
          .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
          .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
      };
      ok = (vkBeginCommandBuffer(cb, &cbbi) == VK_SUCCESS);
      if (ok) {
        if (!sw_bc_full_mip) {
          ok = cmd_ensure_backing_cleared(w, cb, t->backing, abs_mip, 1u, NULL);
        }
        if (ok) {
          cmd_transition_image(w, cb, t->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
          VkBufferImageCopy reg = {
              .bufferOffset = 0,
              .bufferRowLength = 0,
              .bufferImageHeight = 0,
              .imageSubresource = {
                  .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
                  .mipLevel = abs_mip,
                  .baseArrayLayer = abs_slice,
                  .layerCount = 1u,
              },
              .imageOffset = {(int32_t)rr.x, (int32_t)rr.y, (int32_t)rr.z},
              .imageExtent = {rr.width, rr.height, rr.depth},
          };
          vkCmdCopyBufferToImage(cb, xfer_buf, t->backing->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &reg);
          cmd_transition_image(w, cb, t->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL);
          ok = submit_oneshot_sync_cmd(w, cb, fence);
        }
      }
    } else if (ok) {
      uint64_t max_brows = slab_cap / dec_brow_bytes;
      if (max_brows == 0ULL) max_brows = 1ULL;
      for (uint32_t z = 0u; z < rr.depth && ok; z++) {
        uint64_t z_off = (uint64_t)z * bc_bpi;
        for (uint64_t brow = 0ULL; brow < bc_bh && ok; ) {
          uint64_t cbr = bc_bh - brow;
          if (cbr > max_brows) cbr = max_brows;
          uint32_t y_off = (uint32_t)(brow * 4ULL);
          uint64_t y_end = (brow + cbr) * 4ULL;
          if (y_end > (uint64_t)rr.height) y_end = (uint64_t)rr.height;
          uint32_t y_ext = (uint32_t)(y_end - y_off);
          uint64_t slab_bytes = (uint64_t)y_ext * dec_row;
          uint64_t src_off = z_off + brow * bc_bpr;
          if (src_off > rr.data_len ||
              !kido_bc_decode_region(t->sw_bc_mtl_fmt, bc_src + src_off, (size_t)(rr.data_len - src_off),
                                     bc_bpr, 0ULL, xfer_ptr, (size_t)slab_bytes, dec_row, 0ULL,
                                     rr.width, y_ext, 1u)) {
            ok = false;
            break;
          }
          if (slab_bytes > max_touched) max_touched = slab_bytes;
          vkResetCommandBuffer(cb, 0);
          VkCommandBufferBeginInfo cbbi = {
              .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
              .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
          };
          ok = (vkBeginCommandBuffer(cb, &cbbi) == VK_SUCCESS);
          if (ok) {
            cmd_transition_image(w, cb, t->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
            VkBufferImageCopy reg = {
                .bufferOffset = 0,
                .bufferRowLength = 0,
                .bufferImageHeight = 0,
                .imageSubresource = {
                    .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
                    .mipLevel = abs_mip,
                    .baseArrayLayer = abs_slice,
                    .layerCount = 1u,
                },
                .imageOffset = {(int32_t)rr.x, (int32_t)(rr.y + y_off), (int32_t)(rr.z + z)},
                .imageExtent = {rr.width, y_ext, 1u},
            };
            vkCmdCopyBufferToImage(cb, xfer_buf, t->backing->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &reg);
            if (z + 1u == rr.depth && brow + cbr == bc_bh) {
              cmd_transition_image(w, cb, t->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL);
            }
            ok = submit_oneshot_sync_cmd(w, cb, fence);
          }
          brow += cbr;
        }
      }
    }

    bool gpu_idle = (!w->aux_gpu_fault || vkDeviceWaitIdle(w->device) == VK_SUCCESS);
    if (gpu_idle) {
      if (max_touched > 0ULL) memset(xfer_ptr, 0, (size_t)max_touched);
      if (owned_tmp) {
        vkUnmapMemory(w->device, xfer_mem);
        vkDestroyBuffer(w->device, xfer_buf, NULL);
        vkFreeMemory(w->device, xfer_mem, NULL);
      }
    }
    if (!ok) {
      send_err(w->sock_fd, w->aux_gpu_fault ? KMTL_ERR_GPU : KMTL_ERR_INVAL,
               "software BC texture upload failed", out_cap);
      return !w->aux_gpu_fault;
    }
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  VkImageAspectFlags copy_aspect = t->pixfmt.aspect_mask;
  if (t->pixfmt.is_depth && t->pixfmt.is_stencil) {
    copy_aspect = (rr.flags & 2u) ? VK_IMAGE_ASPECT_STENCIL_BIT : VK_IMAGE_ASPECT_DEPTH_BIT;
  }
  kido_vk_pixfmt_t eff_pf = t->pixfmt;
  vk_image_backing_t *xfer_bk = t->backing;
  uint32_t xfer_tex_w = t->width;
  uint32_t xfer_tex_h = t->height;
  uint32_t xfer_total_slices = t->total_slices;
  struct kmtl_tex_region_req eff_rr = rr;
  if (t->pixfmt.is_ycbcr_2p) {
    if (rr.slice > 1u || rr.mipmap_level != 0u || rr.depth != 1u) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid YCbCr 2-plane transfer plane/slice", out_cap);
    }
    if (rr.slice == 1u) {
      if (!t->backing->plane1_backing) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "missing YCbCr plane 1 backing", out_cap);
      }
      xfer_bk = t->backing->plane1_backing;
      xfer_tex_w = xfer_bk->width;
      xfer_tex_h = xfer_bk->height;
      eff_pf.vk_format = t->pixfmt.plane1_vk_format;
      eff_pf.block_bytes = t->pixfmt.plane1_block_bytes;
    }
    xfer_total_slices = 1u;
    eff_rr.slice = 0u;
  } else {
    eff_pf.block_bytes = kido_vk_aspect_block_bytes(&t->pixfmt, copy_aspect);
  }
  if (eff_pf.block_bytes == 0u) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid texture transfer aspect format", out_cap);
  }

  uint64_t min_row = 0;
  if (is_upload) {
    uint64_t avail = (uint64_t)in_len - sizeof(rr);
    if (rr.data_len > avail ||
        !kido_vk_validate_tex_region(xfer_tex_w, xfer_tex_h, t->depth, t->mip_levels, xfer_total_slices,
                                     &eff_pf, &eff_rr, rr.data_len, &min_row)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "replaceRegion bounds exceed texture or payload", out_cap);
    }
  } else {
    uint32_t max_out = (out_cap < KMTL_MAX_OUT_PAYLOAD) ? out_cap : KMTL_MAX_OUT_PAYLOAD;
    if (rr.data_len == 0 || rr.data_len > max_out ||
        !kido_vk_validate_tex_region(xfer_tex_w, xfer_tex_h, t->depth, t->mip_levels, xfer_total_slices,
                                     &eff_pf, &eff_rr, rr.data_len, &min_row)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "getBytes region or output buffer invalid", out_cap);
    }
  }

  /* Drain all in-flight GPU work before reusing slot 0 for synchronous transfer. */
  if (w->slots_in_flight > 0 && !drain_all_inflight(w)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
    return false;
  }
  /* Re-lookup texture pointer after drain. */
  t = find_texture(w, req->handle, req->client_id);
  if (!t || !t->backing) {
    return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown texture handle", out_cap);
  }
  xfer_bk = (t->pixfmt.is_ycbcr_2p && rr.slice == 1u) ? t->backing->plane1_backing : t->backing;
  if (!xfer_bk) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "missing texture backing", out_cap);
  }

  uint64_t blocks_h = ((uint64_t)rr.height + t->pixfmt.block_h - 1ULL) / t->pixfmt.block_h;
  uint64_t stage_row = t->pixfmt.is_xr10 ? ((uint64_t)rr.width * 8ULL) : min_row;
  if (stage_row > UINT64_MAX / blocks_h || stage_row * blocks_h > UINT64_MAX / rr.depth) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "texture transfer size overflow", out_cap);
  }
  uint64_t packed_bytes = stage_row * blocks_h * rr.depth;
  if (packed_bytes == 0 || packed_bytes > KMTL_MAX_IN_PAYLOAD) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid texture transfer size", out_cap);
  }

  VkBuffer xfer_buf = w->xfer_staging_buf;
  VkDeviceMemory xfer_mem = VK_NULL_HANDLE;
  uint8_t *xfer_ptr = w->xfer_staging_ptr;
  bool owned_tmp = false;
  if (packed_bytes > w->slot_staging_bytes) {
    uint64_t tmp_alloc = align_up(packed_bytes, 4096u);
    if (tmp_alloc == 0ULL || !vram_budget_allows(w, tmp_alloc)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "texture staging buffer exceeds VRAM quota", out_cap);
    }
    void *mapped = NULL;
    if (!alloc_host_visible_vk_buffer(w, tmp_alloc, &xfer_buf, &xfer_mem, &mapped)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed to allocate texture staging buffer", out_cap);
    }
    xfer_ptr = (uint8_t *)mapped;
    owned_tmp = true;
  }

  /* Zero-clear shared staging slice prior to transfer to prevent stale cross-call residue. */
  if (!owned_tmp) {
    memset(xfer_ptr, 0, (size_t)packed_bytes);
  }
  if (is_upload) {
    const uint8_t *src = in_payload + sizeof(rr);
    uint64_t bpr = rr.bytes_per_row ? rr.bytes_per_row : min_row;
    uint64_t bpi = rr.bytes_per_image ? rr.bytes_per_image : (bpr * blocks_h);
    uint8_t *dst = xfer_ptr;
    for (uint32_t z = 0; z < rr.depth; z++) {
      const uint8_t *slice_src = src + (uint64_t)z * bpi;
      for (uint64_t row = 0; row < blocks_h; row++) {
        if (t->pixfmt.is_xr10) {
          kido_vk_xr10_to_rgba16f(t->mtl_pixel_format, slice_src + row * bpr,
                                  (uint16_t *)dst, rr.width);
          dst += stage_row;
        } else {
          memcpy(dst, slice_src + row * bpr, (size_t)min_row);
          dst += min_row;
        }
      }
    }
  }

  uint32_t abs_mip = t->pixfmt.is_ycbcr_2p ? 0u : (t->base_level + rr.mipmap_level);
  uint32_t abs_slice = (t->mtl_texture_type == 7u || t->pixfmt.is_ycbcr_2p)
                           ? 0u
                           : (t->base_slice + rr.slice);
  bool full_upload = is_upload &&
                     backing_region_covers_full_mip(xfer_bk, abs_mip, rr.x, rr.y, rr.z,
                                                    rr.width, rr.height, rr.depth,
                                                    abs_slice, 1u, copy_aspect);
  bool ok = true;
  if (full_upload) {
    xfer_bk->needs_clear_mip_mask &= ~(1u << abs_mip);
  } else if ((xfer_bk->needs_clear_mip_mask & (1u << abs_mip)) != 0u &&
             (xfer_bk->pixfmt.is_compressed || xfer_bk->sample_count > 1u ||
              ((xfer_bk->pixfmt.is_depth || xfer_bk->pixfmt.is_stencil) &&
               xfer_bk->img_type == VK_IMAGE_TYPE_3D))) {
    ok = ensure_backing_cleared_aux(w, xfer_bk, abs_mip, 1u);
  }

  VkCommandBuffer cb = w->aux_cmd_buf;
  VkFence fence = w->aux_fence;
  if (ok) {
    vkResetCommandBuffer(cb, 0);
    VkCommandBufferBeginInfo cbbi = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
        .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
    };
    ok = (vkBeginCommandBuffer(cb, &cbbi) == VK_SUCCESS);
  }
  if (ok) {
    if (!full_upload) {
      ok = cmd_ensure_backing_cleared(w, cb, xfer_bk, abs_mip, 1u, NULL);
    }
    if (ok) {
      cmd_transition_image(w, cb, xfer_bk, abs_mip, 1u,
                           is_upload ? VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL
                                     : VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL);
      VkBufferImageCopy reg = {
          .bufferOffset = 0,
          .bufferRowLength = 0,
          .bufferImageHeight = 0,
          .imageSubresource = {
              .aspectMask = copy_aspect,
              .mipLevel = abs_mip,
              .baseArrayLayer = abs_slice,
              .layerCount = 1,
          },
          .imageOffset = {(int32_t)rr.x, (int32_t)rr.y, (int32_t)rr.z},
          .imageExtent = {rr.width, rr.height, rr.depth},
      };
      if (is_upload) {
        vkCmdCopyBufferToImage(cb, xfer_buf, xfer_bk->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &reg);
      } else {
        vkCmdCopyImageToBuffer(cb, xfer_bk->image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, xfer_buf, 1, &reg);
      }
      cmd_transition_image(w, cb, xfer_bk, abs_mip, 1u, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL);
      ok = submit_oneshot_sync_cmd(w, cb, fence);
    }
  }

  if (!ok) {
    bool gpu_idle = (!w->aux_gpu_fault || vkDeviceWaitIdle(w->device) == VK_SUCCESS);
    if (gpu_idle) {
      memset(xfer_ptr, 0, (size_t)packed_bytes);
      if (owned_tmp) {
        vkUnmapMemory(w->device, xfer_mem);
        vkDestroyBuffer(w->device, xfer_buf, NULL);
        vkFreeMemory(w->device, xfer_mem, NULL);
      }
    }
    send_err(w->sock_fd, KMTL_ERR_GPU, "texture transfer GPU command failed", out_cap);
    return false;
  }

  bool sent = true;
  if (is_upload) {
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    sent = send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  } else {
    uint8_t *out_buf = calloc(1, (size_t)rr.data_len);
    if (!out_buf) {
      memset(xfer_ptr, 0, (size_t)packed_bytes);
      if (owned_tmp) {
        vkUnmapMemory(w->device, xfer_mem);
        vkDestroyBuffer(w->device, xfer_buf, NULL);
        vkFreeMemory(w->device, xfer_mem, NULL);
      }
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    uint64_t bpr = rr.bytes_per_row ? rr.bytes_per_row : min_row;
    uint64_t bpi = rr.bytes_per_image ? rr.bytes_per_image : (bpr * blocks_h);
    const uint8_t *src = xfer_ptr;
    bool mask_d24_top = (xfer_bk->vk_format == VK_FORMAT_D24_UNORM_S8_UINT &&
                         copy_aspect == VK_IMAGE_ASPECT_DEPTH_BIT);
    for (uint32_t z = 0; z < rr.depth; z++) {
      uint8_t *slice_dst = out_buf + (uint64_t)z * bpi;
      for (uint64_t row = 0; row < blocks_h; row++) {
        uint8_t *rdst = slice_dst + row * bpr;
        if (t->pixfmt.is_xr10) {
          kido_vk_rgba16f_to_xr10(t->mtl_pixel_format, (const uint16_t *)src, rdst, rr.width);
          src += stage_row;
        } else {
          memcpy(rdst, src, (size_t)min_row);
          if (mask_d24_top) {
            for (uint64_t off = 0u; off + 4ULL <= min_row; off += 4ULL) {
              uint32_t px = 0u;
              memcpy(&px, rdst + off, 4u);
              px &= 0x00FFFFFFu;
              memcpy(rdst + off, &px, 4u);
            }
          }
          src += min_row;
        }
      }
    }
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    sent = send_resp(w->sock_fd, resp, out_buf, (uint32_t)rr.data_len, out_cap);
    free(out_buf);
  }

  memset(xfer_ptr, 0, (size_t)packed_bytes);
  if (owned_tmp) {
    vkUnmapMemory(w->device, xfer_mem);
    vkDestroyBuffer(w->device, xfer_buf, NULL);
    vkFreeMemory(w->device, xfer_mem, NULL);
  }
  return sent;
}

bool handle_create_sampler(worker_t *w,
                                  const struct kmtl_req_hdr *req,
                                  const uint8_t *in_payload,
                                  uint32_t in_len,
                                  uint32_t out_cap) {
  if (!has_client(w, req->client_id)) return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  if (!poll_retire_completed(w)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
    return false;
  }
  if (w->max_samplers_per_client > 0 && count_client_samplers(w, req->client_id) >= w->max_samplers_per_client) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "sampler limit reached", out_cap);
  }
  if (in_len != sizeof(struct kmtl_sampler_desc)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid sampler descriptor size", out_cap);
  }
  struct kmtl_sampler_desc sd;
  memcpy(&sd, in_payload, sizeof(sd));

  VkSamplerAddressMode am_u, am_v, am_w;
  VkBorderColor border;
  VkCompareOp cmp_op;
  if (sd.min_filter > 1u || sd.mag_filter > 1u || sd.mip_filter > 2u ||
      sd.max_anisotropy == 0 || sd.max_anisotropy > 16u ||
      !kido_vk_map_address_mode(sd.s_address_mode, w->has_mirror_clamp, &am_u) ||
      !kido_vk_map_address_mode(sd.t_address_mode, w->has_mirror_clamp, &am_v) ||
      !kido_vk_map_address_mode(sd.r_address_mode, w->has_mirror_clamp, &am_w) ||
      !kido_vk_map_border_color(sd.border_color, &border) ||
      !kido_vk_map_compare_op(sd.compare_function, &cmp_op)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid sampler descriptor fields", out_cap);
  }
  if (sd.s_address_mode == 4u || sd.t_address_mode == 4u || sd.r_address_mode == 4u) {
    border = VK_BORDER_COLOR_FLOAT_TRANSPARENT_BLACK;
  }

  bool unnorm = (sd.normalized_coordinates == 0u);
  VkFilter min_f = (sd.min_filter == 1u) ? VK_FILTER_LINEAR : VK_FILTER_NEAREST;
  VkFilter mag_f = (sd.mag_filter == 1u) ? VK_FILTER_LINEAR : VK_FILTER_NEAREST;
  VkSamplerMipmapMode mip_m = (sd.mip_filter == 2u) ? VK_SAMPLER_MIPMAP_MODE_LINEAR : VK_SAMPLER_MIPMAP_MODE_NEAREST;
  float min_lod = isnan(sd.lod_min_clamp) ? 0.0f : sd.lod_min_clamp;
  float max_lod = (sd.mip_filter == 0u) ? 0.0f : (isnan(sd.lod_max_clamp) ? VK_LOD_CLAMP_NONE : sd.lod_max_clamp);
  if (sd.mip_filter == 0u) min_lod = 0.0f;
  if (max_lod < min_lod) max_lod = min_lod;

  bool aniso = !unnorm && w->has_anisotropy && sd.max_anisotropy > 1u;
  float max_aniso = (float)sd.max_anisotropy;
  if (max_aniso > w->props.limits.maxSamplerAnisotropy) max_aniso = w->props.limits.maxSamplerAnisotropy;
  bool cmp_en = !unnorm && (sd.compare_function != 0u);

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
      .mipLodBias = 0.0f,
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
  if (vkCreateSampler(w->device, &sci, NULL, &samp) != VK_SUCCESS) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "vkCreateSampler failed", out_cap);
  }

  size_t idx = w->samplers_cap;
  for (size_t i = 0; i < w->samplers_cap; i++) {
    if (!w->samplers[i].active) { idx = i; break; }
  }
  if (idx == w->samplers_cap) {
    size_t ncap = 0u;
    vk_sampler_t *ns = (vk_sampler_t *)safe_grow_array(w->samplers, w->samplers_cap, 32u, sizeof(*ns), &ncap, true);
    if (!ns) {
      vkDestroySampler(w->device, samp, NULL);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    w->samplers = ns;
    w->samplers_cap = ncap;
  }

  uint64_t handle = 0u;
  if (!alloc_handle(w, false, &handle)) {
    vkDestroySampler(w->device, samp, NULL);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "sampler handle space exhausted", out_cap);
  }
  vk_sampler_t *s = &w->samplers[idx];
  memset(s, 0, sizeof(*s));
  s->active = true;
  s->handle = handle;
  s->client_id = req->client_id;
  s->sampler = samp;
  s->desc = sd;

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = handle;
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool handle_destroy_sampler(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  vk_sampler_t *s = find_sampler(w, req->handle, req->client_id);
  if (!s) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown sampler handle", out_cap);
  destroy_sampler_slot(w, s);
  struct kmtl_resp_hdr resp = {0};
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool map_stencil_desc(const struct kmtl_stencil_desc *in, VkStencilOpState *out) {
  VkCompareOp cmp;
  VkStencilOp sfail, dfail, pass;
  if (!kido_vk_map_compare_op(in->stencil_compare_function, &cmp) ||
      !kido_vk_map_stencil_op(in->stencil_failure_operation, &sfail) ||
      !kido_vk_map_stencil_op(in->depth_failure_operation, &dfail) ||
      !kido_vk_map_stencil_op(in->depth_stencil_pass_operation, &pass)) {
    return false;
  }
  *out = (VkStencilOpState){
      .failOp = sfail,
      .passOp = pass,
      .depthFailOp = dfail,
      .compareOp = cmp,
      .compareMask = in->read_mask,
      .writeMask = in->write_mask,
      .reference = 0,
  };
  return true;
}

bool handle_create_depth_stencil(worker_t *w,
                                        const struct kmtl_req_hdr *req,
                                        const uint8_t *in_payload,
                                        uint32_t in_len,
                                        uint32_t out_cap) {
  if (!has_client(w, req->client_id)) return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  if (w->max_ds_per_client > 0 && count_client_depth_stencils(w, req->client_id) >= w->max_ds_per_client) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "depth-stencil state limit reached", out_cap);
  }
  if (in_len != sizeof(struct kmtl_depth_stencil_desc)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid depth-stencil descriptor size", out_cap);
  }
  struct kmtl_depth_stencil_desc dsd;
  memcpy(&dsd, in_payload, sizeof(dsd));

  VkCompareOp dcmp;
  if (!kido_vk_map_compare_op(dsd.depth_compare_function, &dcmp)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid depth compare function", out_cap);
  }
  VkStencilOpState front = {
      .failOp = VK_STENCIL_OP_KEEP,
      .passOp = VK_STENCIL_OP_KEEP,
      .depthFailOp = VK_STENCIL_OP_KEEP,
      .compareOp = VK_COMPARE_OP_ALWAYS,
      .compareMask = 0xFFFFFFFFu,
      .writeMask = 0xFFFFFFFFu,
  };
  VkStencilOpState back = front;
  if (dsd.has_front_stencil && !map_stencil_desc(&dsd.front_stencil, &front)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid front stencil descriptor", out_cap);
  }
  if (dsd.has_back_stencil && !map_stencil_desc(&dsd.back_stencil, &back)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid back stencil descriptor", out_cap);
  }

  size_t idx = w->depth_stencils_cap;
  for (size_t i = 0; i < w->depth_stencils_cap; i++) {
    if (!w->depth_stencils[i].active) { idx = i; break; }
  }
  if (idx == w->depth_stencils_cap) {
    size_t ncap = 0u;
    vk_depth_stencil_t *nd = (vk_depth_stencil_t *)safe_grow_array(
        w->depth_stencils, w->depth_stencils_cap, 32u, sizeof(*nd), &ncap, true);
    if (!nd) return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    w->depth_stencils = nd;
    w->depth_stencils_cap = ncap;
  }

  uint64_t handle = 0u;
  if (!alloc_handle(w, false, &handle)) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "depth-stencil handle space exhausted", out_cap);
  }
  vk_depth_stencil_t *d = &w->depth_stencils[idx];
  memset(d, 0, sizeof(*d));
  d->active = true;
  d->handle = handle;
  d->client_id = req->client_id;
  d->depth_compare = dcmp;
  d->depth_write = (dsd.depth_write_enabled != 0u);
  d->depth_test = d->depth_write || (dcmp != VK_COMPARE_OP_ALWAYS);
  d->stencil_test = (dsd.has_front_stencil != 0u) || (dsd.has_back_stencil != 0u);
  d->front = front;
  d->back = back;
  d->desc = dsd;

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = handle;
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool handle_destroy_depth_stencil(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  vk_depth_stencil_t *d = find_depth_stencil(w, req->handle, req->client_id);
  if (!d) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown depth-stencil handle", out_cap);
  destroy_depth_stencil_slot(d);
  struct kmtl_resp_hdr resp = {0};
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool alloc_swapchain_texture(worker_t *w,
                                    uint32_t client_id,
                                    uint32_t width,
                                    uint32_t height,
                                    uint32_t mtl_pf,
                                    bool framebuffer_only,
                                    uint64_t *out_handle) {
  if (!w || !out_handle) return false;
  kido_vk_pixfmt_t pf;
  if (!kido_vk_map_pixel_format(mtl_pf, w->fallback_d32s8, &pf) || pf.is_depth || pf.is_stencil ||
      pf.is_compressed || pf.is_ycbcr_2p) {
    return false;
  }
  VkFormatProperties fp;
  vkGetPhysicalDeviceFormatProperties(w->phys_dev, pf.vk_format, &fp);
  VkFormatFeatureFlags feats = fp.optimalTilingFeatures;
  if ((feats & VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT) == 0u ||
      (feats & VK_FORMAT_FEATURE_TRANSFER_SRC_BIT) == 0u) {
    return false;
  }
  VkImageUsageFlags vk_usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT |
                               VK_IMAGE_USAGE_TRANSFER_DST_BIT;
  if (feats & VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT) vk_usage |= VK_IMAGE_USAGE_SAMPLED_BIT;
  if (!framebuffer_only && (feats & VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT)) {
    vk_usage |= VK_IMAGE_USAGE_STORAGE_BIT;
  }
  VkImageCreateInfo ici = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
      .imageType = VK_IMAGE_TYPE_2D,
      .format = pf.vk_format,
      .extent = {width, height, 1u},
      .mipLevels = 1u,
      .arrayLayers = 1u,
      .samples = VK_SAMPLE_COUNT_1_BIT,
      .tiling = VK_IMAGE_TILING_OPTIMAL,
      .usage = vk_usage,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
      .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
  };
  VkImage img = VK_NULL_HANDLE;
  if (vkCreateImage(w->device, &ici, NULL, &img) != VK_SUCCESS) return false;
  VkMemoryRequirements mr;
  vkGetImageMemoryRequirements(w->device, img, &mr);
  if (!vram_budget_allows(w, mr.size)) {
    vkDestroyImage(w->device, img, NULL);
    return false;
  }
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
  bk->img_type = VK_IMAGE_TYPE_2D;
  bk->vk_usage = vk_usage;
  bk->pixfmt = pf;
  bk->aspect_mask = VK_IMAGE_ASPECT_COLOR_BIT;
  bk->width = width;
  bk->height = height;
  bk->depth = 1u;
  bk->mip_levels = 1u;
  bk->array_layers = 1u;
  bk->sample_count = 1u;
  bk->allocated_bytes = mr.size;
  for (uint32_t m = 0; m < 16u; m++) bk->mip_layouts[m] = VK_IMAGE_LAYOUT_UNDEFINED;
  bk->needs_clear_mip_mask = 1u;
  w->tex_vram_bytes += mr.size;

  VkImageViewCreateInfo ivci = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
      .image = bk->image,
      .viewType = VK_IMAGE_VIEW_TYPE_2D,
      .format = pf.vk_format,
      .components = {VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY,
                     VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY},
      .subresourceRange = {
          .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
          .baseMipLevel = 0u,
          .levelCount = 1u,
          .baseArrayLayer = 0u,
          .layerCount = 1u,
      },
  };
  VkImageView view = VK_NULL_HANDLE;
  if (vkCreateImageView(w->device, &ivci, NULL, &view) != VK_SUCCESS) {
    backing_release(w, bk);
    return false;
  }

  size_t idx = w->textures_cap;
  for (size_t i = 0; i < w->textures_cap; i++) {
    if (!w->textures[i].active) { idx = i; break; }
  }
  if (idx == w->textures_cap) {
    size_t ncap = 0u;
    vk_texture_t *nt = (vk_texture_t *)safe_grow_array(w->textures, w->textures_cap, 64u, sizeof(*nt), &ncap, true);
    if (!nt) {
      vkDestroyImageView(w->device, view, NULL);
      backing_release(w, bk);
      return false;
    }
    w->textures = nt;
    w->textures_cap = ncap;
  }

  uint64_t handle = 0u;
  if (!alloc_handle(w, false, &handle)) {
    vkDestroyImageView(w->device, view, NULL);
    backing_release(w, bk);
    return false;
  }
  vk_texture_t *t = &w->textures[idx];
  memset(t, 0, sizeof(*t));
  t->active = true;
  t->handle = handle;
  t->client_id = client_id;
  t->backing = bk;
  t->sample_view = view;
  t->attach_view = view;
  t->mtl_texture_type = 2u; /* MTLTextureType2D */
  t->mtl_pixel_format = mtl_pf;
  t->pixfmt = pf;
  t->width = width;
  t->height = height;
  t->depth = 1u;
  t->mip_levels = 1u;
  t->array_length = 1u;
  t->total_slices = 1u;
  t->sample_count = 1u;
  t->storage_mode = framebuffer_only ? KMTL_STORAGE_MODE_PRIVATE : KMTL_STORAGE_MODE_SHARED;
  t->usage = framebuffer_only ? 0x5u : 0x7u;
  t->view_type = VK_IMAGE_VIEW_TYPE_2D;
  t->swizzle = ivci.components;
  t->can_linear_blit = (feats & VK_FORMAT_FEATURE_BLIT_SRC_BIT) &&
                       (feats & VK_FORMAT_FEATURE_BLIT_DST_BIT) &&
                       (feats & VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT);
  t->desc.texture_type = 2u;
  t->desc.pixel_format = mtl_pf;
  t->desc.width = width;
  t->desc.height = height;
  t->desc.depth = 1u;
  t->desc.mipmap_level_count = 1u;
  t->desc.sample_count = 1u;
  t->desc.array_length = 1u;
  t->desc.storage_mode = t->storage_mode;
  t->desc.usage = t->usage;
  *out_handle = handle;
  return true;
}

bool alloc_swapchain_textures(worker_t *w,
                                     uint32_t client_id,
                                     uint32_t width,
                                     uint32_t height,
                                     uint32_t mtl_pf,
                                     uint32_t count,
                                     bool framebuffer_only,
                                     uint64_t *handles_out) {
  uint32_t created = 0u;
  for (uint32_t i = 0; i < count; i++) {
    if (!alloc_swapchain_texture(w, client_id, width, height, mtl_pf, framebuffer_only, &handles_out[i])) {
      for (uint32_t j = 0; j < created; j++) {
        surface_drop_tex_cb(handles_out[j], w);
        handles_out[j] = 0u;
      }
      return false;
    }
    created++;
  }
  return true;
}

void fill_surface_info(const worker_t *w, const kmtl_surface_t *s, struct kmtl_surface_info *out) {
  memset(out, 0, sizeof(*out));
  out->width = s ? s->width : w->display.default_width;
  out->height = s ? s->height : w->display.default_height;
  out->window_width = w->display.default_width;
  out->window_height = w->display.default_height;
  out->scale_milli = 1000u;
  out->pixel_format = s ? s->pixel_format : MTL_FMT_BGRA8_UNORM;
  out->drawable_count = s ? s->drawable_count : KMTL_SURFACE_DEFAULT_DRAWABLES;
  out->state_flags = 0u;
}

bool handle_display_rpc(worker_t *w,
                               const struct kmtl_req_hdr *req,
                               const uint8_t *in_payload,
                               uint32_t in_len,
                               uint32_t out_cap) {
  if (!w->display.enabled || !w->has_graphics) {
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "display presentation not supported on worker", out_cap);
  }
  if (!has_client(w, req->client_id)) {
    return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  }
  if (!w->surfaces_init) {
    if (!kmtl_surface_table_init(&w->surfaces, NULL)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "surface table init failed", out_cap);
    }
    kmtl_surface_table_set_quota(&w->surfaces, KMTL_MAX_SURFACES_PER_CLIENT);
    w->surfaces_init = true;
  }
  if (!poll_retire_completed(w)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
    return false;
  }

  switch (req->opcode) {
  case KMTL_OP_CREATE_SURFACE: {
    if (in_len != sizeof(struct kmtl_surface_desc)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid surface descriptor size", out_cap);
    }
    struct kmtl_surface_desc sd;
    memcpy(&sd, in_payload, sizeof(sd));
    uint32_t sw = sd.width ? sd.width : w->display.default_width;
    uint32_t sh = sd.height ? sd.height : w->display.default_height;
    uint32_t pf = sd.pixel_format ? sd.pixel_format : MTL_FMT_BGRA8_UNORM;
    uint32_t dc = kmtl_surface_clamp_drawable_count(sd.drawable_count);
    bool fb_only = (sd.flags & KMTL_SURFACE_FLAG_FRAMEBUFFER_ONLY) != 0u;
    bool disp_sync = (sd.flags & KMTL_SURFACE_FLAG_DISPLAY_SYNC) != 0u;
    if (sw == 0u || sh == 0u || sw > KMTL_SURFACE_MAX_DIM || sh > KMTL_SURFACE_MAX_DIM ||
        !kmtl_surface_valid_pixel_format(pf)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid surface parameters", out_cap);
    }
    if (kmtl_surface_count_client(&w->surfaces, req->client_id) >= KMTL_MAX_SURFACES_PER_CLIENT) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "surface limit reached", out_cap);
    }
    uint64_t shandle = 0u;
    if (!alloc_handle(w, false, &shandle)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "surface handle space exhausted", out_cap);
    }
    uint64_t tex_handles[KMTL_MAX_SWAPCHAIN_DRAWABLES] = {0};
    if (!alloc_swapchain_textures(w, req->client_id, sw, sh, pf, dc, fb_only, tex_handles)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed creating swapchain textures", out_cap);
    }
    kmtl_surface_t *s = kmtl_surface_create(&w->surfaces, shandle, req->client_id, sw, sh, pf, dc,
                                            fb_only, disp_sync, tex_handles);
    if (!s) {
      for (uint32_t i = 0; i < dc; i++) surface_drop_tex_cb(tex_handles[i], w);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed registering display surface", out_cap);
    }
    struct kmtl_surface_info info;
    fill_surface_info(w, s, &info);
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = shandle;
    resp.arg0 = ((uint64_t)sw & 0xFFFFFFFFULL) | (((uint64_t)sh & 0xFFFFFFFFULL) << 32);
    resp.arg1 = dc;
    return send_resp(w->sock_fd, resp, &info, (uint32_t)sizeof(info), out_cap);
  }

  case KMTL_OP_DESTROY_SURFACE: {
    uint64_t old_tex[KMTL_MAX_SWAPCHAIN_DRAWABLES] = {0};
    uint32_t old_cnt = 0u;
    if (!kmtl_surface_destroy(&w->surfaces, req->handle, req->client_id, old_tex, &old_cnt)) {
      return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown surface handle", out_cap);
    }
    for (uint32_t i = 0; i < old_cnt; i++) surface_drop_tex_cb(old_tex[i], w);
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0u, out_cap);
  }

  case KMTL_OP_CONFIGURE_SURFACE: {
    kmtl_surface_t *s = kmtl_surface_find(&w->surfaces, req->handle, req->client_id);
    if (!s) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown surface handle", out_cap);
    if (in_len != sizeof(struct kmtl_surface_desc)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid surface descriptor size", out_cap);
    }
    struct kmtl_surface_desc sd;
    memcpy(&sd, in_payload, sizeof(sd));
    if ((sd.flags & KMTL_SURFACE_FLAG_QUERY_ONLY) == 0u) {
      uint32_t nw = sd.width ? sd.width : s->width;
      uint32_t nh = sd.height ? sd.height : s->height;
      uint32_t npf = sd.pixel_format ? sd.pixel_format : s->pixel_format;
      uint32_t ndc = sd.drawable_count ? kmtl_surface_clamp_drawable_count(sd.drawable_count) : s->drawable_count;
      bool nfb = (sd.flags & KMTL_SURFACE_FLAG_FRAMEBUFFER_ONLY) != 0u;
      bool nsync = (sd.flags & KMTL_SURFACE_FLAG_DISPLAY_SYNC) != 0u;
      bool rebuild = (nw != s->width || nh != s->height || npf != s->pixel_format ||
                      ndc != s->drawable_count || nfb != s->framebuffer_only);
      if (rebuild) {
        uint64_t new_tex[KMTL_MAX_SWAPCHAIN_DRAWABLES] = {0};
        uint64_t old_tex[KMTL_MAX_SWAPCHAIN_DRAWABLES] = {0};
        uint32_t old_cnt = 0u;
        if (!alloc_swapchain_textures(w, req->client_id, nw, nh, npf, ndc, nfb, new_tex)) {
          return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed rebuilding swapchain textures", out_cap);
        }
        if (!kmtl_surface_reconfigure(s, nw, nh, npf, ndc, nfb, nsync, new_tex, old_tex, &old_cnt)) {
          for (uint32_t i = 0; i < ndc; i++) surface_drop_tex_cb(new_tex[i], w);
          return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid surface reconfigure", out_cap);
        }
        for (uint32_t i = 0; i < old_cnt; i++) surface_drop_tex_cb(old_tex[i], w);
      } else {
        (void)kmtl_surface_reconfigure(s, nw, nh, npf, ndc, nfb, nsync, NULL, NULL, NULL);
      }
    }
    struct kmtl_surface_info info;
    fill_surface_info(w, s, &info);
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = s->handle;
    return send_resp(w->sock_fd, resp, &info, (uint32_t)sizeof(info), out_cap);
  }

  case KMTL_OP_ACQUIRE_DRAWABLE: {
    kmtl_surface_t *s = kmtl_surface_find(&w->surfaces, req->handle, req->client_id);
    if (!s) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown surface handle", out_cap);
    uint32_t sidx = 0u;
    uint64_t did = 0u;
    uint64_t tex_h = 0u;
    if (!kmtl_surface_acquire(s, &sidx, &did, &tex_h)) {
      if (w->slots_in_flight > 0 && kmtl_surface_has_presenting(s)) {
        if (!retire_oldest_slot(w, NULL)) {
          send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
          return false;
        }
        s = kmtl_surface_find(&w->surfaces, req->handle, req->client_id);
        if (!s || !kmtl_surface_acquire(s, &sidx, &did, &tex_h)) {
          return send_err(w->sock_fd, KMTL_ERR_BUSY, "no free swapchain drawable available", out_cap);
        }
      } else {
        return send_err(w->sock_fd, KMTL_ERR_BUSY, "no free swapchain drawable available", out_cap);
      }
    }
    struct kmtl_drawable_info dinfo = {
        .drawable_id = did,
        .texture_handle = tex_h,
        .width = s->width,
        .height = s->height,
        .pixel_format = s->pixel_format,
        .state_flags = 0u,
    };
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = did;
    resp.arg0 = tex_h;
    resp.arg1 = ((uint64_t)s->width & 0xFFFFFFFFULL) | (((uint64_t)s->height & 0xFFFFFFFFULL) << 32);
    return send_resp(w->sock_fd, resp, &dinfo, (uint32_t)sizeof(dinfo), out_cap);
  }

  case KMTL_OP_PRESENT_DRAWABLE: {
    kmtl_surface_t *s = kmtl_surface_find(&w->surfaces, req->handle, req->client_id);
    if (!s) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown surface handle", out_cap);
    if (in_len != sizeof(struct kmtl_present_req)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid present request size", out_cap);
    }
    struct kmtl_present_req pr;
    memcpy(&pr, in_payload, sizeof(pr));
    if ((pr.flags & KMTL_PRESENT_FLAG_DISCARD) != 0u) {
      if (!kmtl_surface_discard(s, pr.drawable_id)) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid drawable_id for discard", out_cap);
      }
      struct kmtl_resp_hdr resp = {0};
      return send_resp(w->sock_fd, resp, NULL, 0u, out_cap);
    }

    bool direct_tex = (pr.drawable_id == 0u && req->arg0 != 0u);
    uint32_t sidx = 0u;
    uint32_t sgen = 0u;
    uint64_t tex_h = 0u;
    if (direct_tex) {
      tex_h = req->arg0;
      if (!find_texture(w, tex_h, req->client_id)) {
        return send_err(w->sock_fd, KMTL_ERR_INVALID_HANDLE, "unknown direct present texture handle", out_cap);
      }
    } else if (!kmtl_surface_begin_present(s, pr.drawable_id, &sidx, &tex_h, &sgen)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid drawable_id for present", out_cap);
    }

    if (w->display.map_base != NULL) {
      /* Web display readback needs prior GPU writes completed before staging copy. */
      if (w->slots_in_flight > 0 && !drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
    } else if (!poll_retire_completed(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }

    s = kmtl_surface_find(&w->surfaces, req->handle, req->client_id);
    vk_texture_t *tx = find_texture(w, tex_h, req->client_id);
    if (tx && tx->backing && !tx->pixfmt.is_compressed && !tx->pixfmt.is_ycbcr_2p &&
        tx->width > 0u && tx->height > 0u) {
      if (w->kms.enabled) {
        if (tx->backing->needs_clear_mip_mask & 1u) {
          (void)ensure_backing_cleared_aux(w, tx->backing, 0u, 1u);
        }
        (void)kido_vk_kms_present(&w->kms,
                                  tx->backing->image,
                                  tx->backing->vk_format,
                                  tx->width,
                                  tx->height,
                                  &tx->backing->mip_layouts[0],
                                  w->has_sync2,
                                  w->pfn_cmd_pipeline_barrier2,
                                  worker_fence_timeout_ns(w));
        tx->backing->mip_sync[0].epoch = w->sync_epoch;
        tx->backing->mip_sync[0].pending_read_stages |= VK_PIPELINE_STAGE_2_TRANSFER_BIT;
      }
      if (w->display.map_base && tx->pixfmt.block_bytes > 0u) {
        uint64_t stage_bpp = tx->pixfmt.is_xr10 ? 8ULL : (uint64_t)tx->pixfmt.block_bytes;
        uint32_t wire_pf = tx->pixfmt.is_xr10 ? MTL_FMT_RGBA16_FLOAT : tx->mtl_pixel_format;
        uint64_t row_bytes = (uint64_t)tx->width * stage_bpp;
        uint64_t total_bytes = row_bytes * (uint64_t)tx->height;
        if (total_bytes > 0ULL && total_bytes <= (uint64_t)w->display.max_slot_bytes) {
          VkBuffer xbuf = w->xfer_staging_buf;
          VkDeviceMemory xmem = VK_NULL_HANDLE;
          uint8_t *xptr = w->xfer_staging_ptr;
          bool owned = false;
          if (total_bytes > w->slot_staging_bytes) {
            uint64_t tmp_alloc = align_up(total_bytes, 4096u);
            void *mapped = NULL;
            if (tmp_alloc > 0ULL && alloc_host_visible_vk_buffer(w, tmp_alloc, &xbuf, &xmem, &mapped)) {
              xptr = (uint8_t *)mapped;
              owned = true;
            } else {
              xptr = NULL;
            }
          }
          if (xptr) {
            VkCommandBuffer cb = w->aux_cmd_buf;
            vkResetCommandBuffer(cb, 0);
            VkCommandBufferBeginInfo cbbi = {
                .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
                .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
            };
            if (vkBeginCommandBuffer(cb, &cbbi) == VK_SUCCESS) {
              if (cmd_ensure_backing_cleared(w, cb, tx->backing, 0u, 1u, NULL)) {
                cmd_transition_image(w, cb, tx->backing, 0u, 1u, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL);
                VkBufferImageCopy reg = {
                    .imageSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
                    .imageExtent = {tx->width, tx->height, 1u},
                };
                vkCmdCopyImageToBuffer(cb, tx->backing->image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, xbuf, 1u, &reg);
                cmd_transition_image(w, cb, tx->backing, 0u, 1u, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL);
                if (submit_oneshot_sync_cmd(w, cb, w->aux_fence)) {
                  (void)kido_vk_display_publish(&w->display, tx->width, tx->height, wire_pf,
                                                (uint32_t)row_bytes, xptr, (size_t)total_bytes,
                                                monotonic_ns() / 1000ULL);
                }
              }
            }
            if (owned) {
              vkUnmapMemory(w->device, xmem);
              vkDestroyBuffer(w->device, xbuf, NULL);
              vkFreeMemory(w->device, xmem, NULL);
            }
          }
        }
      }
    }
    if (!direct_tex && s) {
      (void)kmtl_surface_finish_present(s, sidx, sgen);
    }
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0u, out_cap);
  }

  default:
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "unsupported display opcode", out_cap);
  }
}
