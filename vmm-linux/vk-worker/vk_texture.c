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
  if (bk->astc_shadow) {
    uint64_t sh_bytes = kido_astc_shadow_allocated_bytes(bk->astc_shadow);
    if (w->tex_vram_bytes >= sh_bytes) w->tex_vram_bytes -= sh_bytes;
    else w->tex_vram_bytes = 0ULL;
    kido_astc_shadow_destroy(bk->astc_shadow);
    bk->astc_shadow = NULL;
  }
  if (w->tex_vram_bytes >= bk->allocated_bytes) w->tex_vram_bytes -= bk->allocated_bytes;
  else w->tex_vram_bytes = 0ULL;
  if (bk->image) vkDestroyImage(w->device, bk->image, NULL);
  if (bk->memory) vkFreeMemory(w->device, bk->memory, NULL);
  free(bk);
}

void destroy_texture_slot_now(worker_t *w, vk_texture_t *t) {
  if (!t->active) return;
  if (t->storage_view && t->storage_view != t->sample_view && t->storage_view != t->attach_view) {
    vkDestroyImageView(w->device, t->storage_view, NULL);
  }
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

bool texture_owned_by_surface(const worker_t *w, uint64_t tex_handle) {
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
  if (t->handle != 0u && !t->pending_destroy && w->iosurfaces.initialized) {
    kido_vk_iosurf_release_handle(&w->iosurfaces, t->handle, iosurf_drop_backing_cb, w);
  }
  if (t->inflight_refs > 0) {
    t->pending_destroy = true;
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
    return;
  }
  destroy_sampler_slot_now(w, s);
}

void destroy_depth_stencil_slot_now(vk_depth_stencil_t *d) {
  if (!d->active) return;
  memset(d, 0, sizeof(*d));
}

void destroy_depth_stencil_slot(vk_depth_stencil_t *d) {
  if (!d->active) return;
  if (d->inflight_refs > 0) {
    d->pending_destroy = true;
    return;
  }
  destroy_depth_stencil_slot_now(d);
}

#ifdef VK_KHR_acceleration_structure
#define KMTL_VK_AS_WRITE_BIT VK_ACCESS_2_ACCELERATION_STRUCTURE_WRITE_BIT_KHR
#else
#define KMTL_VK_AS_WRITE_BIT 0ULL
#endif

#define KMTL_VK_WRITE_ACCESS_MASK                                                  \
  (VK_ACCESS_2_SHADER_WRITE_BIT | VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT |           \
   VK_ACCESS_2_TRANSFER_WRITE_BIT | VK_ACCESS_2_COLOR_ATTACHMENT_WRITE_BIT |       \
   VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT | VK_ACCESS_2_MEMORY_WRITE_BIT | \
   VK_ACCESS_2_HOST_WRITE_BIT | KMTL_VK_AS_WRITE_BIT)

static inline void sync_state_normalize(vk_sync_state_t *st, uint64_t epoch) {
  if (st->epoch != epoch) {
    memset(st, 0, sizeof(*st));
    st->epoch = epoch;
  }
}

void vk_sync_state_record_transfer_write(worker_t *w, vk_buffer_t *buf) {
  if (!w || !buf) return;
  vk_sync_state_t *st = &buf->sync;
  sync_state_normalize(st, w->sync_epoch);
  st->prev_write_stage = 0ULL;
  st->prev_write_access = 0ULL;
  st->prev_synced_read_stages = 0ULL;
  st->prev_synced_read_access = 0ULL;
  st->write_stage = VK_PIPELINE_STAGE_2_TRANSFER_BIT;
  st->write_access = VK_ACCESS_2_TRANSFER_WRITE_BIT;
  st->write_enc_id = 0ULL;
  st->synced_read_stages = 0ULL;
  st->synced_read_access = 0ULL;
  st->prev_read_stages = 0ULL;
  st->pending_read_stages = 0ULL;
  st->read_enc_id = 0ULL;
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
  b->flush_count++;
  b->n_img = 0u;
  b->n_buf = 0u;
}

static void barrier_batch_flush_if_buf_present(const worker_t *w,
                                               VkCommandBuffer cb,
                                               vk_barrier_batch_t *b,
                                               VkBuffer buffer) {
  for (uint32_t i = 0u; i < b->n_buf; i++) {
    if (b->buf[i].buffer == buffer) {
      vk_barrier_batch_flush(w, cb, b);
      return;
    }
  }
}

static void barrier_batch_flush_if_img_present(const worker_t *w,
                                               VkCommandBuffer cb,
                                               vk_barrier_batch_t *b,
                                               VkImage image,
                                               uint32_t mip) {
  for (uint32_t i = 0u; i < b->n_img; i++) {
    if (b->img[i].image == image && b->img[i].subresourceRange.baseMipLevel == mip) {
      vk_barrier_batch_flush(w, cb, b);
      return;
    }
  }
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
    bool same_wr_enc = (skip_same_enc && st->write_enc_id == enc_id);
    bool same_rd_enc = (skip_same_enc && st->read_enc_id == enc_id);
    VkPipelineStageFlags2 src_wr =
        st->prev_write_stage | (same_wr_enc ? 0ULL : st->write_stage);
    VkAccessFlags2 src_wr_acc =
        st->prev_write_access | (same_wr_enc ? 0ULL : st->write_access);
    VkPipelineStageFlags2 src_rd =
        st->prev_read_stages | (same_rd_enc ? 0ULL : st->pending_read_stages);
    VkPipelineStageFlags2 src_stage = src_wr | src_rd;
    if (src_stage != 0ULL) {
      VkPipelineStageFlags2 syn_st =
          same_wr_enc ? st->prev_synced_read_stages : st->synced_read_stages;
      VkAccessFlags2 syn_acc =
          same_wr_enc ? st->prev_synced_read_access : st->synced_read_access;
      VkAccessFlags2 dst_acc = 0ULL;
      if (src_wr_acc != 0ULL) {
        dst_acc = dst_access;
      } else if (src_wr != 0ULL) {
        VkAccessFlags2 rd_bits = dst_access & ~KMTL_VK_WRITE_ACCESS_MASK;
        if (rd_bits != 0ULL &&
            (((syn_st & dst_stage) != dst_stage) || ((syn_acc & rd_bits) != rd_bits))) {
          dst_acc = rd_bits;
        }
      }
      barrier_batch_flush_if_buf_present(w, cb, b, buf->buffer);
      if (b->n_buf == KMTL_BARRIER_BATCH_CAP) vk_barrier_batch_flush(w, cb, b);
      b->buf[b->n_buf++] = (VkBufferMemoryBarrier2){
          .sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER_2,
          .srcStageMask = src_stage,
          .srcAccessMask = src_wr_acc,
          .dstStageMask = dst_stage,
          /* Pure WAR or already-visible RMW needs execution ordering only, avoiding cache flush. */
          .dstAccessMask = dst_acc,
          .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .buffer = buf->buffer,
          .offset = 0ULL,
          .size = VK_WHOLE_SIZE,
      };
    }
    VkAccessFlags2 wr_acc = dst_access & KMTL_VK_WRITE_ACCESS_MASK;
    if (st->write_enc_id != enc_id) {
      /* Preserve prior-encoder writes so same-encoder skip_same_enc reads (e.g. indirect args)
         still synchronize visibility against earlier encoders. */
      st->prev_write_stage |= st->write_stage;
      st->prev_write_access |= st->write_access;
      st->prev_synced_read_stages = 0ULL;
      st->prev_synced_read_access = 0ULL;
      st->write_stage = dst_stage;
      st->write_access = wr_acc;
      st->write_enc_id = enc_id;
    } else if (skip_same_enc) {
      st->write_stage |= dst_stage;
      st->write_access |= wr_acc;
    } else {
      st->prev_write_stage = 0ULL;
      st->prev_write_access = 0ULL;
      st->prev_synced_read_stages = 0ULL;
      st->prev_synced_read_access = 0ULL;
      st->write_stage = dst_stage;
      st->write_access = wr_acc;
    }
    st->synced_read_stages = 0ULL;
    st->synced_read_access = 0ULL;
    st->prev_read_stages = 0ULL;
    if (!same_rd_enc) {
      st->pending_read_stages = 0ULL;
      st->read_enc_id = 0ULL;
    }
  } else {
    if (skip_same_enc && st->write_enc_id == enc_id) {
      if (st->prev_write_stage != 0ULL &&
          (((st->prev_synced_read_stages & dst_stage) != dst_stage) ||
           ((st->prev_synced_read_access & dst_access) != dst_access))) {
        VkPipelineStageFlags2 wide_st = st->prev_synced_read_stages | dst_stage;
        VkAccessFlags2 wide_acc = st->prev_synced_read_access | dst_access;
        barrier_batch_flush_if_buf_present(w, cb, b, buf->buffer);
        if (b->n_buf == KMTL_BARRIER_BATCH_CAP) vk_barrier_batch_flush(w, cb, b);
        b->buf[b->n_buf++] = (VkBufferMemoryBarrier2){
            .sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER_2,
            .srcStageMask = st->prev_write_stage,
            .srcAccessMask = st->prev_write_access,
            .dstStageMask = wide_st,
            .dstAccessMask = wide_acc,
            .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
            .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
            .buffer = buf->buffer,
            .offset = 0ULL,
            .size = VK_WHOLE_SIZE,
        };
        st->prev_write_stage = wide_st;
        st->prev_write_access = 0ULL;
        st->prev_synced_read_stages = wide_st;
        st->prev_synced_read_access = wide_acc;
      }
    } else {
      VkPipelineStageFlags2 all_wr = st->prev_write_stage | st->write_stage;
      VkAccessFlags2 all_wr_acc = st->prev_write_access | st->write_access;
      if (all_wr != 0ULL &&
          (((st->synced_read_stages & dst_stage) != dst_stage) ||
           ((st->synced_read_access & dst_access) != dst_access))) {
        VkPipelineStageFlags2 wide_st = st->synced_read_stages | dst_stage;
        VkAccessFlags2 wide_acc = st->synced_read_access | dst_access;
        barrier_batch_flush_if_buf_present(w, cb, b, buf->buffer);
        if (b->n_buf == KMTL_BARRIER_BATCH_CAP) vk_barrier_batch_flush(w, cb, b);
        b->buf[b->n_buf++] = (VkBufferMemoryBarrier2){
            .sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER_2,
            .srcStageMask = all_wr,
            .srcAccessMask = all_wr_acc,
            .dstStageMask = wide_st,
            .dstAccessMask = wide_acc,
            .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
            .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
            .buffer = buf->buffer,
            .offset = 0ULL,
            .size = VK_WHOLE_SIZE,
        };
        st->prev_write_stage = 0ULL;
        st->prev_write_access = 0ULL;
        st->write_stage = wide_st;
        st->write_access = 0ULL;
        st->synced_read_stages = wide_st;
        st->synced_read_access = wide_acc;
        st->prev_synced_read_stages = wide_st;
        st->prev_synced_read_access = wide_acc;
      }
    }
    if (st->read_enc_id != enc_id) {
      st->prev_read_stages |= st->pending_read_stages;
      st->pending_read_stages = dst_stage;
      st->read_enc_id = enc_id;
    } else {
      st->pending_read_stages |= dst_stage;
    }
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
      VkPipelineStageFlags2 src_stage = st->prev_write_stage | st->write_stage |
                                        st->prev_read_stages | st->pending_read_stages;
      VkAccessFlags2 src_access = st->prev_write_access | st->write_access;
      if (src_stage == 0ULL) {
        src_stage = VK_PIPELINE_STAGE_2_NONE;
        src_access = 0ULL;
      }
      barrier_batch_flush_if_img_present(w, cb, b, bk->image, m);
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
      st->prev_write_stage = 0ULL;
      st->prev_write_access = 0ULL;
      st->prev_synced_read_stages = 0ULL;
      st->prev_synced_read_access = 0ULL;
      st->prev_read_stages = 0ULL;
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
      bool same_wr_enc = (skip_same_enc && st->write_enc_id == enc_id);
      bool same_rd_enc = (skip_same_enc && st->read_enc_id == enc_id);
      VkPipelineStageFlags2 src_wr =
          st->prev_write_stage | (same_wr_enc ? 0ULL : st->write_stage);
      VkAccessFlags2 src_wr_acc =
          st->prev_write_access | (same_wr_enc ? 0ULL : st->write_access);
      VkPipelineStageFlags2 src_rd =
          st->prev_read_stages | (same_rd_enc ? 0ULL : st->pending_read_stages);
      VkPipelineStageFlags2 src_stage = src_wr | src_rd;
      if (src_stage != 0ULL) {
        VkPipelineStageFlags2 syn_st =
            same_wr_enc ? st->prev_synced_read_stages : st->synced_read_stages;
        VkAccessFlags2 syn_acc =
            same_wr_enc ? st->prev_synced_read_access : st->synced_read_access;
        VkAccessFlags2 dst_acc = 0ULL;
        if (src_wr_acc != 0ULL) {
          dst_acc = dst_access;
        } else if (src_wr != 0ULL) {
          VkAccessFlags2 rd_bits = dst_access & ~KMTL_VK_WRITE_ACCESS_MASK;
          if (rd_bits != 0ULL &&
              (((syn_st & dst_stage) != dst_stage) || ((syn_acc & rd_bits) != rd_bits))) {
            dst_acc = rd_bits;
          }
        }
        barrier_batch_flush_if_img_present(w, cb, b, bk->image, m);
        if (b->n_img == KMTL_BARRIER_BATCH_CAP) vk_barrier_batch_flush(w, cb, b);
        b->img[b->n_img++] = (VkImageMemoryBarrier2){
            .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER_2,
            .srcStageMask = src_stage,
            .srcAccessMask = src_wr_acc,
            .dstStageMask = dst_stage,
            .dstAccessMask = dst_acc,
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
      if (st->write_enc_id != enc_id) {
        st->prev_write_stage |= st->write_stage;
        st->prev_write_access |= st->write_access;
        st->prev_synced_read_stages = 0ULL;
        st->prev_synced_read_access = 0ULL;
        st->write_stage = dst_stage;
        st->write_access = wr_acc;
        st->write_enc_id = enc_id;
      } else if (skip_same_enc) {
        st->write_stage |= dst_stage;
        st->write_access |= wr_acc;
      } else {
        st->prev_write_stage = 0ULL;
        st->prev_write_access = 0ULL;
        st->prev_synced_read_stages = 0ULL;
        st->prev_synced_read_access = 0ULL;
        st->write_stage = dst_stage;
        st->write_access = wr_acc;
      }
      st->synced_read_stages = 0ULL;
      st->synced_read_access = 0ULL;
      st->prev_read_stages = 0ULL;
      if (!same_rd_enc) {
        st->pending_read_stages = 0ULL;
        st->read_enc_id = 0ULL;
      }
    } else {
      if (skip_same_enc && st->write_enc_id == enc_id) {
        if (st->prev_write_stage != 0ULL &&
            (((st->prev_synced_read_stages & dst_stage) != dst_stage) ||
             ((st->prev_synced_read_access & dst_access) != dst_access))) {
          VkPipelineStageFlags2 wide_st = st->prev_synced_read_stages | dst_stage;
          VkAccessFlags2 wide_acc = st->prev_synced_read_access | dst_access;
          barrier_batch_flush_if_img_present(w, cb, b, bk->image, m);
          if (b->n_img == KMTL_BARRIER_BATCH_CAP) vk_barrier_batch_flush(w, cb, b);
          b->img[b->n_img++] = (VkImageMemoryBarrier2){
              .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER_2,
              .srcStageMask = st->prev_write_stage,
              .srcAccessMask = st->prev_write_access,
              .dstStageMask = wide_st,
              .dstAccessMask = wide_acc,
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
          st->prev_write_stage = wide_st;
          st->prev_write_access = 0ULL;
          st->prev_synced_read_stages = wide_st;
          st->prev_synced_read_access = wide_acc;
        }
      } else {
        VkPipelineStageFlags2 all_wr = st->prev_write_stage | st->write_stage;
        VkAccessFlags2 all_wr_acc = st->prev_write_access | st->write_access;
        if (all_wr != 0ULL &&
            (((st->synced_read_stages & dst_stage) != dst_stage) ||
             ((st->synced_read_access & dst_access) != dst_access))) {
          VkPipelineStageFlags2 wide_st = st->synced_read_stages | dst_stage;
          VkAccessFlags2 wide_acc = st->synced_read_access | dst_access;
          barrier_batch_flush_if_img_present(w, cb, b, bk->image, m);
          if (b->n_img == KMTL_BARRIER_BATCH_CAP) vk_barrier_batch_flush(w, cb, b);
          b->img[b->n_img++] = (VkImageMemoryBarrier2){
              .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER_2,
              .srcStageMask = all_wr,
              .srcAccessMask = all_wr_acc,
              .dstStageMask = wide_st,
              .dstAccessMask = wide_acc,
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
          st->prev_write_stage = 0ULL;
          st->prev_write_access = 0ULL;
          st->write_stage = wide_st;
          st->write_access = 0ULL;
          st->synced_read_stages = wide_st;
          st->synced_read_access = wide_acc;
          st->prev_synced_read_stages = wide_st;
          st->prev_synced_read_access = wide_acc;
        }
      }
      if (st->read_enc_id != enc_id) {
        st->prev_read_stages |= st->pending_read_stages;
        st->pending_read_stages = dst_stage;
        st->read_enc_id = enc_id;
      } else {
        st->pending_read_stages |= dst_stage;
      }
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


bool worker_resolve_tex_pixfmt_ext(const worker_t *w,
                                   uint32_t mtl_pixel_format,
                                   uint32_t mtl_texture_type,
                                   uint32_t width,
                                   uint32_t height,
                                   bool force_sw_bc,
                                   bool force_sw_astc,
                                   int astc_bc7_override,
                                   kido_vk_pixfmt_t *out_vk_pf,
                                   uint32_t *out_sw_bc_mtl_fmt,
                                   uint32_t *out_sw_astc_mtl_fmt,
                                   bool *out_sw_astc_is_bc7) {
  if (out_sw_bc_mtl_fmt) *out_sw_bc_mtl_fmt = 0u;
  if (out_sw_astc_mtl_fmt) *out_sw_astc_mtl_fmt = 0u;
  if (out_sw_astc_is_bc7) *out_sw_astc_is_bc7 = false;
  if ((!w->has_texture_compression_bc || force_sw_bc) && kido_bc_is_format(mtl_pixel_format)) {
    uint32_t dec_fmt = kido_bc_decoded_mtl_format(mtl_pixel_format);
    if (!dec_fmt || !kido_vk_map_pixel_format_ex(dec_fmt, worker_fmt_flags(w), out_vk_pf)) {
      return false;
    }
    if (out_sw_bc_mtl_fmt) *out_sw_bc_mtl_fmt = mtl_pixel_format;
    return true;
  }
  if ((!w->has_texture_compression_astc_ldr || force_sw_astc) &&
      kido_astc_is_format(mtl_pixel_format)) {
    bool is_2d_like = (mtl_texture_type == 2u || mtl_texture_type == 3u ||
                       mtl_texture_type == 5u || mtl_texture_type == 6u);
    bool use_bc7 = false;
    if (astc_bc7_override >= 0) {
      use_bc7 = (astc_bc7_override != 0) && w->has_texture_compression_bc && is_2d_like;
    } else if (w->has_texture_compression_bc && is_2d_like) {
      if (w->astc_backing_mode == KIDO_VK_ASTC_BACKING_BC7) {
        use_bc7 = true;
      } else if (w->astc_backing_mode == KIDO_VK_ASTC_BACKING_AUTO) {
        use_bc7 = ((uint64_t)width * (uint64_t)height >= 4096ULL);
      }
    }
    uint32_t dec_fmt = use_bc7 ? kido_astc_bc7_mtl_format(mtl_pixel_format)
                               : kido_astc_decoded_mtl_format(mtl_pixel_format);
    if (!dec_fmt || !kido_vk_map_pixel_format_ex(dec_fmt, worker_fmt_flags(w), out_vk_pf)) {
      return false;
    }
    if (out_sw_astc_mtl_fmt) *out_sw_astc_mtl_fmt = mtl_pixel_format;
    if (out_sw_astc_is_bc7) *out_sw_astc_is_bc7 = use_bc7;
    return true;
  }
  return kido_vk_map_pixel_format_ex(mtl_pixel_format, worker_fmt_flags(w), out_vk_pf);
}

bool worker_resolve_tex_pixfmt(const worker_t *w,
                                      uint32_t mtl_pixel_format,
                                      bool force_sw_bc,
                                      kido_vk_pixfmt_t *out_vk_pf,
                                      uint32_t *out_sw_bc_mtl_fmt) {
  return worker_resolve_tex_pixfmt_ext(w, mtl_pixel_format, 2u, 0u, 0u, force_sw_bc, false, 0,
                                       out_vk_pf, out_sw_bc_mtl_fmt, NULL, NULL);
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
  kido_vk_pixfmt_t sw_comp_pf;
  const kido_vk_pixfmt_t *pf = &tex->pixfmt;
  if (tex->sw_bc_mtl_fmt != 0u) {
    if (!kido_vk_map_pixel_format(tex->sw_bc_mtl_fmt, false, &sw_comp_pf)) return false;
    pf = &sw_comp_pf;
  } else if (tex->sw_astc_mtl_fmt != 0u) {
    if (!kido_vk_map_pixel_format(tex->sw_astc_mtl_fmt, false, &sw_comp_pf)) return false;
    pf = &sw_comp_pf;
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

static const VkComponentMapping k_vk_swizzle_identity = {
    .r = VK_COMPONENT_SWIZZLE_IDENTITY,
    .g = VK_COMPONENT_SWIZZLE_IDENTITY,
    .b = VK_COMPONENT_SWIZZLE_IDENTITY,
    .a = VK_COMPONENT_SWIZZLE_IDENTITY,
};

static inline bool tex_fail(int32_t *code_out,
                            const char **msg_out,
                            int32_t code,
                            const char *msg) {
  if (code_out) *code_out = code;
  if (msg_out) *msg_out = msg;
  return false;
}

static bool vk_tex_bgra8_needs_rgba8_storage_fallback(const worker_t *w,
                                                      VkFormat fmt,
                                                      VkFormatFeatureFlags feats,
                                                      bool *out_needs_extended_usage) {
  if (out_needs_extended_usage) *out_needs_extended_usage = false;
  if (!kido_vk_bgra8_needs_rgba8_storage_fallback(fmt,
                                                  w->has_storage_image_write_without_format,
                                                  w->has_storage_image_read_without_format)) {
    return false;
  }
  VkFormatProperties rgba_fp;
  vkGetPhysicalDeviceFormatProperties(w->phys_dev, VK_FORMAT_R8G8B8A8_UNORM, &rgba_fp);
  if ((rgba_fp.optimalTilingFeatures & VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT) == 0u) {
    return false;
  }
  if ((feats & VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT) == 0u && out_needs_extended_usage) {
    *out_needs_extended_usage = true;
  }
  return true;
}

static bool alloc_image_backing_raw(worker_t *w,
                                    const VkImageCreateInfo *ici,
                                    const kido_vk_pixfmt_t *pf,
                                    uint32_t sample_count,
                                    uint32_t sw_bc_mtl_fmt,
                                    bool is_transient,
                                    bool drain_on_vram_oom,
                                    const struct kmtl_texture_desc *create_desc,
                                    vk_image_backing_t **out_bk,
                                    int32_t *err_code_out,
                                    const char **err_msg_out,
                                    bool *fatal_out) {
  if (fatal_out) *fatal_out = false;
  VkImage img = VK_NULL_HANDLE;
  if (vkCreateImage(w->device, ici, NULL, &img) != VK_SUCCESS) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_NOMEM, "vkCreateImage failed");
  }
  VkMemoryRequirements mr;
  vkGetImageMemoryRequirements(w->device, img, &mr);
  if (drain_on_vram_oom && !vram_budget_allows(w, mr.size) && w->slots_in_flight > 0) {
    if (!drain_all_inflight(w)) {
      vkDestroyImage(w->device, img, NULL);
      if (fatal_out) *fatal_out = true;
      return tex_fail(err_code_out, err_msg_out, KMTL_ERR_GPU, "in-flight GPU command buffer failed");
    }
  }
  if (!vram_budget_allows(w, mr.size)) {
    vkDestroyImage(w->device, img, NULL);
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_NOMEM, "GPU VRAM memory quota exhausted");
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
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_NOMEM,
                    "no suitable Vulkan memory type for image");
  }
  bool is_lazy =
      (w->mem_props.memoryTypes[(uint32_t)mtype].propertyFlags &
       VK_MEMORY_PROPERTY_LAZILY_ALLOCATED_BIT) != 0;
  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .allocationSize = mr.size,
      .memoryTypeIndex = (uint32_t)mtype,
  };
  VkDeviceMemory mem = VK_NULL_HANDLE;
  if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS) {
    vkDestroyImage(w->device, img, NULL);
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_NOMEM,
                    "vkAllocateMemory for texture failed");
  }
  if (vkBindImageMemory(w->device, img, mem, 0) != VK_SUCCESS) {
    vkDestroyImage(w->device, img, NULL);
    vkFreeMemory(w->device, mem, NULL);
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_NOMEM, "vkBindImageMemory failed");
  }
  vk_image_backing_t *bk = calloc(1, sizeof(*bk));
  if (!bk) {
    vkDestroyImage(w->device, img, NULL);
    vkFreeMemory(w->device, mem, NULL);
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_NOMEM, "host OOM");
  }
  bk->ref_count = 1u;
  bk->image = img;
  bk->memory = mem;
  bk->vk_format = ici->format;
  bk->img_type = ici->imageType;
  bk->vk_usage = ici->usage;
  bk->pixfmt = *pf;
  bk->is_transient = is_transient;
  bk->transient_needs_init = is_transient;
  bk->is_lazily_allocated = is_lazy;
  bk->is_cube_compatible = (ici->flags & VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT) != 0;
  bk->is_mutable_format = (ici->flags & VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT) != 0;
  bk->aspect_mask = pf->is_s8_fallback_d24s8
                        ? (VK_IMAGE_ASPECT_DEPTH_BIT | VK_IMAGE_ASPECT_STENCIL_BIT)
                        : pf->aspect_mask;
  bk->width = ici->extent.width;
  bk->height = ici->extent.height;
  bk->depth = ici->extent.depth;
  bk->mip_levels = ici->mipLevels;
  bk->array_layers = ici->arrayLayers;
  bk->sample_count = sample_count;
  bk->allocated_bytes = mr.size;
  bk->sw_bc_mtl_fmt = sw_bc_mtl_fmt;
  if (create_desc) bk->create_desc = *create_desc;
  for (uint32_t m = 0; m < 16u; m++) bk->mip_layouts[m] = VK_IMAGE_LAYOUT_UNDEFINED;
  /* Defer zero-initialization until first read or partial overwrite to avoid per-create GPU sync stalls.
   * Non-lazy DEVICE_LOCAL fallback backings for memoryless textures must also be cleared before read/resolve. */
  {
    uint32_t all_mips = (ici->mipLevels >= 16u) ? 0xFFFFu : ((1u << ici->mipLevels) - 1u);
    bk->needs_clear_mip_mask =
        (is_transient && (is_lazy || ici->imageType == VK_IMAGE_TYPE_3D)) ? 0u : all_mips;
  }
  w->tex_vram_bytes += mr.size;
  *out_bk = bk;
  return true;
}

bool create_ycbcr_plane1_backing(worker_t *w,
                                        vk_image_backing_t *plane0_bk,
                                        const kido_vk_pixfmt_t *pf,
                                        uint32_t width,
                                        uint32_t height,
                                        int32_t *err_code_out,
                                        const char **err_msg_out,
                                        bool *fatal_out) {
  if (fatal_out) *fatal_out = false;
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
  kido_vk_pixfmt_t p1_pf = *pf;
  p1_pf.vk_format = pf->plane1_vk_format;
  p1_pf.block_bytes = pf->plane1_block_bytes;
  p1_pf.is_ycbcr_2p = false;
  p1_pf.plane1_vk_format = VK_FORMAT_UNDEFINED;
  p1_pf.plane1_block_bytes = 0u;
  struct kmtl_texture_desc p1_td;
  memset(&p1_td, 0, sizeof(p1_td));
  p1_td.texture_type = 2u;
  p1_td.pixel_format = (plane0_bk->create_desc.pixel_format == MTL_FMT_YCBCR10_420_2P)
                           ? MTL_FMT_RG16_UNORM
                           : MTL_FMT_RG8_UNORM;
  p1_td.width = p1_w;
  p1_td.height = p1_h;
  p1_td.depth = 1u;
  p1_td.mipmap_level_count = 1u;
  p1_td.sample_count = 1u;
  p1_td.array_length = 1u;
  p1_td.storage_mode = plane0_bk->create_desc.storage_mode;
  p1_td.usage = plane0_bk->create_desc.usage ? plane0_bk->create_desc.usage : 0x1u;

  vk_image_backing_t *p1_bk = NULL;
  if (!alloc_image_backing_raw(w, &p1_ici, &p1_pf, 1u, 0u, false, false, &p1_td, &p1_bk,
                               err_code_out, err_msg_out, fatal_out)) {
    return false;
  }
  plane0_bk->plane1_backing = p1_bk;
  return true;
}

bool ensure_transient_backing_storable(worker_t *w,
                                       vk_cmd_slot_t *slot,
                                       vk_image_backing_t *bk) {
  if (!w || !slot || !bk) return false;
  if (!bk->is_transient) return true;
  if ((bk->vk_usage & VK_IMAGE_USAGE_TRANSIENT_ATTACHMENT_BIT) == 0u &&
      !bk->is_lazily_allocated) {
    return true;
  }

  VkImageUsageFlags new_usage = bk->vk_usage & ~VK_IMAGE_USAGE_TRANSIENT_ATTACHMENT_BIT;
  if (new_usage == 0u) return false;
  VkSampleCountFlagBits vk_samples = VK_SAMPLE_COUNT_1_BIT;
  (void)kido_vk_map_sample_count(bk->sample_count ? bk->sample_count : 1u, &vk_samples);
  VkImageCreateFlags cflags = 0u;
  if (bk->is_cube_compatible) cflags |= VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT;
  if (bk->img_type == VK_IMAGE_TYPE_3D) cflags |= VK_IMAGE_CREATE_2D_ARRAY_COMPATIBLE_BIT;
  if (bk->create_desc.usage & 0x10u) cflags |= VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT;

  VkImageCreateInfo ici = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
      .flags = cflags,
      .imageType = bk->img_type,
      .format = bk->vk_format,
      .extent = {bk->width, bk->height, bk->depth},
      .mipLevels = bk->mip_levels,
      .arrayLayers = bk->array_layers,
      .samples = vk_samples,
      .tiling = VK_IMAGE_TILING_OPTIMAL,
      .usage = new_usage,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
      .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
  };
  VkImage new_img = VK_NULL_HANDLE;
  if (vkCreateImage(w->device, &ici, NULL, &new_img) != VK_SUCCESS) return false;

  VkMemoryRequirements mr;
  vkGetImageMemoryRequirements(w->device, new_img, &mr);
  if (!vram_budget_allows(w, mr.size)) {
    worker_evict_idle_alias_scratches(w);
  }
  if (!vram_budget_allows(w, mr.size)) {
    vkDestroyImage(w->device, new_img, NULL);
    return false;
  }

  /* Select non-lazy memory so STORE_OP_STORE + LOAD_OP_LOAD across splits is backed in VRAM. */
  int mtype = -1;
  for (uint32_t i = 0u; i < w->mem_props.memoryTypeCount; i++) {
    if ((mr.memoryTypeBits & (1u << i)) == 0u) continue;
    VkMemoryPropertyFlags flags = w->mem_props.memoryTypes[i].propertyFlags;
    if ((flags & VK_MEMORY_PROPERTY_LAZILY_ALLOCATED_BIT) != 0u) continue;
    if ((flags & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT) != 0u) {
      mtype = (int)i;
      break;
    }
    if (mtype < 0) mtype = (int)i;
  }
  if (mtype < 0) {
    vkDestroyImage(w->device, new_img, NULL);
    return false;
  }

  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .allocationSize = mr.size,
      .memoryTypeIndex = (uint32_t)mtype,
  };
  VkDeviceMemory new_mem = VK_NULL_HANDLE;
  if (vkAllocateMemory(w->device, &mai, NULL, &new_mem) != VK_SUCCESS) {
    vkDestroyImage(w->device, new_img, NULL);
    return false;
  }
  if (vkBindImageMemory(w->device, new_img, new_mem, 0) != VK_SUCCESS) {
    vkFreeMemory(w->device, new_mem, NULL);
    vkDestroyImage(w->device, new_img, NULL);
    return false;
  }

  size_t n_match = 0u;
  for (size_t i = 0u; i < w->textures_cap; i++) {
    if (w->textures[i].active && w->textures[i].backing == bk) n_match++;
  }
  size_t *match_idx = n_match ? calloc(n_match, sizeof(*match_idx)) : NULL;
  VkImageView *new_sample_views = n_match ? calloc(n_match, sizeof(*new_sample_views)) : NULL;
  VkImageView *new_attach_views = n_match ? calloc(n_match, sizeof(*new_attach_views)) : NULL;
  if (n_match && (!match_idx || !new_sample_views || !new_attach_views)) {
    free(match_idx);
    free(new_sample_views);
    free(new_attach_views);
    vkFreeMemory(w->device, new_mem, NULL);
    vkDestroyImage(w->device, new_img, NULL);
    return false;
  }

  bool views_ok = true;
  size_t mi = 0u;
  for (size_t i = 0u; i < w->textures_cap && views_ok; i++) {
    vk_texture_t *t = &w->textures[i];
    if (!t->active || t->backing != bk) continue;
    match_idx[mi] = i;
    VkImageAspectFlags sample_aspect = t->pixfmt.is_depth     ? VK_IMAGE_ASPECT_DEPTH_BIT
                                       : t->pixfmt.is_stencil ? VK_IMAGE_ASPECT_STENCIL_BIT
                                                              : VK_IMAGE_ASPECT_COLOR_BIT;
    VkImageViewCreateInfo svci = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
        .image = new_img,
        .viewType = t->view_type,
        .format = t->pixfmt.vk_format,
        .components = t->swizzle,
        .subresourceRange = {
            .aspectMask = sample_aspect,
            .baseMipLevel = t->base_level,
            .levelCount = t->mip_levels,
            .baseArrayLayer = t->base_slice,
            .layerCount = (t->mtl_texture_type == 7u) ? 1u : t->total_slices,
        },
    };
    if (vkCreateImageView(w->device, &svci, NULL, &new_sample_views[mi]) != VK_SUCCESS) {
      views_ok = false;
      break;
    }
    if (t->attach_view != VK_NULL_HANDLE) {
      if (t->attach_view == t->sample_view) {
        new_attach_views[mi] = new_sample_views[mi];
      } else {
        VkImageViewCreateInfo avci = svci;
        avci.components = (VkComponentMapping){
            VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY,
            VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY,
        };
        avci.subresourceRange.aspectMask = t->pixfmt.aspect_mask;
        if (vkCreateImageView(w->device, &avci, NULL, &new_attach_views[mi]) != VK_SUCCESS) {
          views_ok = false;
          break;
        }
      }
    }
    mi++;
  }

  size_t deferred_views_before = slot->n_deferred_views;
  if (views_ok) {
    if (!slot_push_deferred_img(slot, bk->image, bk->memory, bk->allocated_bytes)) {
      views_ok = false;
    }
    for (size_t k = 0u; k < mi && views_ok; k++) {
      vk_texture_t *t = &w->textures[match_idx[k]];
      if (t->sample_view != VK_NULL_HANDLE && !slot_push_deferred_view(slot, t->sample_view)) {
        views_ok = false;
        break;
      }
      if (t->attach_view != VK_NULL_HANDLE && t->attach_view != t->sample_view &&
          !slot_push_deferred_view(slot, t->attach_view)) {
        views_ok = false;
        break;
      }
    }
    if (!views_ok) {
      slot->n_deferred_views = deferred_views_before;
      if (slot->n_deferred_imgs > 0u) slot->n_deferred_imgs--;
    }
  }

  if (!views_ok) {
    for (size_t k = 0u; k < n_match; k++) {
      if (new_attach_views[k] != VK_NULL_HANDLE && new_attach_views[k] != new_sample_views[k]) {
        vkDestroyImageView(w->device, new_attach_views[k], NULL);
      }
      if (new_sample_views[k] != VK_NULL_HANDLE) {
        vkDestroyImageView(w->device, new_sample_views[k], NULL);
      }
    }
    free(match_idx);
    free(new_sample_views);
    free(new_attach_views);
    vkFreeMemory(w->device, new_mem, NULL);
    vkDestroyImage(w->device, new_img, NULL);
    return false;
  }

  bk->image = new_img;
  bk->memory = new_mem;
  bk->allocated_bytes = mr.size;
  bk->vk_usage = new_usage;
  bk->is_lazily_allocated = false;
  bk->transient_needs_init = true;
  bk->needs_clear_mip_mask =
      (bk->img_type == VK_IMAGE_TYPE_3D)
          ? 0u
          : ((bk->mip_levels >= 16u) ? 0xFFFFu : ((1u << bk->mip_levels) - 1u));
  w->tex_vram_bytes += mr.size;
  for (uint32_t m = 0u; m < 16u; m++) bk->mip_layouts[m] = VK_IMAGE_LAYOUT_UNDEFINED;
  memset(bk->mip_sync, 0, sizeof(bk->mip_sync));

  for (size_t k = 0u; k < mi; k++) {
    vk_texture_t *t = &w->textures[match_idx[k]];
    t->sample_view = new_sample_views[k];
    t->attach_view = new_attach_views[k];
  }
  for (size_t i = 0u; i < slot->n_saved_tex_layouts && i < slot->n_used_texs; i++) {
    size_t tidx = slot->used_tex_idx[i];
    if (tidx < w->textures_cap && w->textures[tidx].active && w->textures[tidx].backing == bk) {
      for (uint32_t m = 0u; m < 16u; m++) slot->saved_tex_layouts[i][m] = VK_IMAGE_LAYOUT_UNDEFINED;
      memset(slot->saved_tex_sync[i], 0, sizeof(slot->saved_tex_sync[i]));
      slot->saved_tex_clear_masks[i] = vk_pack_backing_clear_state(bk);
    }
  }

  free(match_idx);
  free(new_sample_views);
  free(new_attach_views);
  return true;
}

bool vk_tex_create_root_backing(worker_t *w,
                                const struct kmtl_texture_desc *td,
                                bool force_sw_bc,
                                bool drain_on_vram_oom,
                                vk_tex_resolved_t *out,
                                int32_t *err_code_out,
                                const char **err_msg_out,
                                bool *fatal_out) {
  if (fatal_out) *fatal_out = false;
  memset(out, 0, sizeof(*out));
  out->parent_user_swizzle = k_vk_swizzle_identity;

  kido_vk_pixfmt_t pf;
  uint32_t sw_bc_mtl_fmt = 0u;
  uint32_t sw_astc_mtl_fmt = 0u;
  bool sw_astc_is_bc7 = false;
  VkImageType img_type = VK_IMAGE_TYPE_2D;
  VkImageViewType view_type = VK_IMAGE_VIEW_TYPE_2D;
  if (!worker_resolve_tex_pixfmt_ext(w, td->pixel_format, td->texture_type, td->width, td->height,
                                     force_sw_bc, false, -1, &pf, &sw_bc_mtl_fmt,
                                     &sw_astc_mtl_fmt, &sw_astc_is_bc7) ||
      !kido_vk_map_texture_type(td->texture_type, &img_type, &view_type)) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL, "unsupported texture format or type");
  }
  if ((sw_bc_mtl_fmt != 0u || sw_astc_mtl_fmt != 0u) && td->sample_count > 1u) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                    "MSAA unsupported on compressed textures");
  }
  if (td->width == 0 || td->width > 16384u ||
      td->height == 0 || td->height > 16384u ||
      td->depth == 0 || td->depth > 2048u ||
      td->array_length == 0 || td->array_length > 2048u ||
      td->mipmap_level_count == 0 || td->mipmap_level_count > 16u ||
      td->sample_count == 0 || td->sample_count > 16u ||
      td->storage_mode > KMTL_STORAGE_MODE_MEMORYLESS) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                    "invalid texture dimensions or storageMode");
  }
  VkSampleCountFlagBits vk_samples = VK_SAMPLE_COUNT_1_BIT;
  if (!kido_vk_map_sample_count(td->sample_count, &vk_samples)) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL, "unsupported texture sampleCount");
  }
  if (td->sample_count > 1u) {
    VkSampleCountFlags allowed = (pf.is_depth || pf.is_stencil)
                                     ? w->props.limits.framebufferDepthSampleCounts
                                     : w->props.limits.framebufferColorSampleCounts;
    if ((allowed & vk_samples) == 0 || td->mipmap_level_count != 1u) {
      return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                      "unsupported MSAA sampleCount or mipmap count");
    }
  }
  uint32_t mtl_tex_type = td->texture_type;
  if (mtl_tex_type == 6u && !w->has_image_cube_array) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                    "cube array textures unsupported on this GPU");
  }

  uint32_t width = td->width;
  uint32_t height = (mtl_tex_type == 0u || mtl_tex_type == 1u) ? 1u : td->height;
  uint32_t depth = (mtl_tex_type == 7u) ? td->depth : 1u;
  uint32_t mip_levels = td->mipmap_level_count;
  uint32_t sample_count = td->sample_count;
  uint32_t array_length = td->array_length;
  uint32_t total_slices = (mtl_tex_type == 5u || mtl_tex_type == 6u)
                              ? (td->array_length * 6u)
                              : td->array_length;
  if (mtl_tex_type == 7u) total_slices = 1u;
  if (mip_levels > max_mip_levels_for_extent(width, height, depth)) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                    "mipmapLevelCount exceeds texture dimensions");
  }
  if ((mtl_tex_type == 5u || mtl_tex_type == 6u) && (width != height || sample_count != 1u)) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                    "cube texture must be square and single-sample");
  }
  if (img_type == VK_IMAGE_TYPE_1D && width > w->props.limits.maxImageDimension1D) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL, "1D texture exceeds device limit");
  }
  if (img_type == VK_IMAGE_TYPE_2D &&
      (width > w->props.limits.maxImageDimension2D || height > w->props.limits.maxImageDimension2D)) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL, "2D texture exceeds device limit");
  }
  if ((mtl_tex_type == 5u || mtl_tex_type == 6u) && width > w->props.limits.maxImageDimensionCube) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL, "cube texture exceeds device limit");
  }
  if (img_type == VK_IMAGE_TYPE_3D &&
      (width > w->props.limits.maxImageDimension3D || height > w->props.limits.maxImageDimension3D ||
       depth > w->props.limits.maxImageDimension3D || sample_count != 1u)) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL, "3D texture exceeds device limit");
  }
  if (total_slices > w->props.limits.maxImageArrayLayers) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                    "texture arrayLayers exceeds device limit");
  }
  if (pf.is_ycbcr_2p &&
      (mtl_tex_type != 2u || sample_count != 1u || mip_levels != 1u || total_slices != 1u)) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                    "2-plane YCbCr requires 2D single-sample 1-mip texture");
  }

  uint32_t storage_mode = td->storage_mode;
  uint32_t usage = td->usage;
  if (usage == 0u) {
    usage = (storage_mode == KMTL_STORAGE_MODE_MEMORYLESS) ? 0x4u : 0x1u;
  }

  VkFormatProperties fp;
  vkGetPhysicalDeviceFormatProperties(w->phys_dev, pf.vk_format, &fp);
  VkFormatFeatureFlags feats = fp.optimalTilingFeatures;
  if (feats == 0) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                    "pixel format unsupported on Vulkan GPU");
  }

  bool is_transient = false;
  VkImageUsageFlags vk_usage = 0;
  bool wants_transient = (storage_mode == KMTL_STORAGE_MODE_MEMORYLESS) &&
                         !pf.is_compressed && sw_bc_mtl_fmt == 0u && sw_astc_mtl_fmt == 0u &&
                         !pf.is_ycbcr_2p && ((usage & (0x1u | 0x2u)) == 0u);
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
  bool bgra_storage_mutable = false;
  bool bgra_storage_ext_usage = false;
  if (!is_transient) {
    if (feats & VK_FORMAT_FEATURE_TRANSFER_SRC_BIT) vk_usage |= VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
    if (feats & VK_FORMAT_FEATURE_TRANSFER_DST_BIT) vk_usage |= VK_IMAGE_USAGE_TRANSFER_DST_BIT;
    if (feats & VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT) vk_usage |= VK_IMAGE_USAGE_SAMPLED_BIT;
    if (sw_bc_mtl_fmt != 0u || sw_astc_mtl_fmt != 0u) {
      if ((feats & VK_FORMAT_FEATURE_TRANSFER_DST_BIT) == 0u) {
        return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                        "decoded compressed backing format lacks transfer dst support");
      }
      vk_usage |= VK_IMAGE_USAGE_TRANSFER_DST_BIT;
    } else if (pf.is_depth || pf.is_stencil) {
      if (feats & VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT) {
        vk_usage |= VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT;
      } else if (usage & 0x4u) {
        return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                        "depth-stencil format unsupported as attachment");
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
    if (sw_bc_mtl_fmt == 0u && sw_astc_mtl_fmt == 0u && (usage & 0x2u) && sample_count == 1u) {
      if (vk_tex_bgra8_needs_rgba8_storage_fallback(w, pf.vk_format, feats,
                                                    &bgra_storage_ext_usage)) {
        vk_usage |= VK_IMAGE_USAGE_STORAGE_BIT;
        bgra_storage_mutable = true;
      } else if (feats & VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT) {
        vk_usage |= VK_IMAGE_USAGE_STORAGE_BIT;
      }
    }
  }
  if (vk_usage == 0) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                    "no supported Vulkan image usage for texture");
  }
  if ((pf.is_d32s8_fallback_d24s8 || pf.is_s8_fallback_d24s8) && !w->logged_d24s8_fallback) {
    w->logged_d24s8_fallback = true;
    fprintf(stderr,
            "kido-vk-worker: GPU lacks native D32_SFLOAT_S8_UINT/S8_UINT; using D24_UNORM_S8_UINT fallback\n");
  }
  bool can_linear_blit = !is_transient &&
                         (feats & VK_FORMAT_FEATURE_BLIT_SRC_BIT) &&
                         (feats & VK_FORMAT_FEATURE_BLIT_DST_BIT) &&
                         (feats & VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT);

  VkImageCreateFlags create_flags = 0;
  if (mtl_tex_type == 5u || mtl_tex_type == 6u) {
    create_flags |= VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT;
  }
  if (mtl_tex_type == 7u) create_flags |= VK_IMAGE_CREATE_2D_ARRAY_COMPATIBLE_BIT;
  if ((usage & 0x10u) || bgra_storage_mutable) create_flags |= VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT;
  if (bgra_storage_ext_usage) create_flags |= VK_IMAGE_CREATE_EXTENDED_USAGE_BIT;
  if (mtl_tex_type == 3u && width == height && total_slices >= 6u && sample_count == 1u &&
      width <= w->props.limits.maxImageDimensionCube) {
    VkImageFormatProperties cube_ifp;
    if (vkGetPhysicalDeviceImageFormatProperties(
            w->phys_dev, pf.vk_format, img_type, VK_IMAGE_TILING_OPTIMAL, vk_usage,
            create_flags | VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT, &cube_ifp) == VK_SUCCESS) {
      create_flags |= VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT;
    }
  }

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
  vk_image_backing_t *bk = NULL;
  if (!alloc_image_backing_raw(w, &ici, &pf, sample_count, sw_bc_mtl_fmt, is_transient,
                               drain_on_vram_oom, td, &bk, err_code_out, err_msg_out, fatal_out)) {
    return false;
  }
  if (sw_astc_mtl_fmt != 0u) {
    bk->sw_astc_mtl_fmt = sw_astc_mtl_fmt;
    bk->sw_astc_is_bc7 = sw_astc_is_bc7;
    bk->astc_shadow = kido_astc_shadow_create(sw_astc_mtl_fmt, width, height, depth, mip_levels,
                                              total_slices, mtl_tex_type == 7u);
    if (!bk->astc_shadow) {
      backing_release(w, bk);
      return tex_fail(err_code_out, err_msg_out, KMTL_ERR_NOMEM,
                      "failed allocating ASTC shadow buffer");
    }
  }
  if (pf.is_ycbcr_2p) {
    int32_t p1_err = KMTL_ERR_NOMEM;
    const char *p1_msg = "failed creating YCbCr plane 1";
    bool p1_fatal = false;
    if (!create_ycbcr_plane1_backing(w, bk, &pf, width, height, &p1_err, &p1_msg, &p1_fatal)) {
      if (!p1_fatal || vkDeviceWaitIdle(w->device) == VK_SUCCESS) {
        backing_release(w, bk);
      }
      if (fatal_out) *fatal_out = p1_fatal;
      return tex_fail(err_code_out, err_msg_out, p1_err, p1_msg);
    }
  }

  *out = (vk_tex_resolved_t){
      .backing = bk,
      .pixfmt = pf,
      .view_type = view_type,
      .mtl_texture_type = mtl_tex_type,
      .mtl_pixel_format = td->pixel_format,
      .sw_bc_mtl_fmt = sw_bc_mtl_fmt,
      .sw_astc_mtl_fmt = sw_astc_mtl_fmt,
      .width = width,
      .height = height,
      .depth = depth,
      .mip_levels = mip_levels,
      .array_length = array_length,
      .total_slices = total_slices,
      .sample_count = sample_count,
      .storage_mode = storage_mode,
      .usage = usage,
      .parent_user_swizzle = k_vk_swizzle_identity,
      .can_linear_blit = can_linear_blit,
      .desc = *td,
  };
  return true;
}

bool vk_tex_resolve_view_desc(worker_t *w,
                              const vk_tex_parent_info_t *par,
                              const struct kmtl_texture_desc *td,
                              bool allow_zero_counts,
                              vk_tex_resolved_t *out,
                              int32_t *err_code_out,
                              const char **err_msg_out) {
  memset(out, 0, sizeof(*out));
  if (!par || !par->backing || !td) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL, "invalid parent texture for view");
  }

  uint32_t mtl_pixel_format = td->pixel_format;
  uint32_t mtl_tex_type = td->texture_type;
  uint32_t v_mips = (allow_zero_counts && td->level_count == 0u) ? 1u : td->level_count;
  uint32_t v_slices = (allow_zero_counts && td->slice_count == 0u) ? 1u : td->slice_count;
  kido_vk_pixfmt_t pf;
  uint32_t sw_bc_mtl_fmt = 0u;
  uint32_t sw_astc_mtl_fmt = 0u;
  VkImageType img_type = VK_IMAGE_TYPE_2D;
  VkImageViewType view_type = VK_IMAGE_VIEW_TYPE_2D;
  bool a8_over_r8_view = false;

  if (par->pixfmt.is_ycbcr_2p) {
    /* Per-plane view of a 2-plane YCbCr texture: base_slice 0 = Y plane, base_slice 1 = CbCr plane. */
    if (td->base_slice > 1u || v_slices != 1u || td->base_level != 0u || v_mips != 1u ||
        mtl_tex_type != 2u) {
      return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                      "invalid YCbCr plane texture view range");
    }
    bool is_p10 = (par->mtl_pixel_format == MTL_FMT_YCBCR10_420_2P);
    uint32_t expected_fmt =
        (td->base_slice == 0u) ? (is_p10 ? MTL_FMT_R16_UNORM : MTL_FMT_R8_UNORM)
                               : (is_p10 ? MTL_FMT_RG16_UNORM : MTL_FMT_RG8_UNORM);
    if (mtl_pixel_format == 0u) mtl_pixel_format = expected_fmt;
    if (mtl_pixel_format != expected_fmt ||
        !worker_resolve_tex_pixfmt(w, mtl_pixel_format, false, &pf, &sw_bc_mtl_fmt) ||
        !kido_vk_map_texture_type(mtl_tex_type, &img_type, &view_type)) {
      return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                      "incompatible YCbCr plane view format");
    }
    vk_image_backing_t *plane_bk =
        (td->base_slice == 0u) ? par->backing : par->backing->plane1_backing;
    if (!plane_bk || plane_bk->ref_count == UINT32_MAX) {
      return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL, "YCbCr plane backing unavailable");
    }
    plane_bk->ref_count++;
    *out = (vk_tex_resolved_t){
        .backing = plane_bk,
        .pixfmt = pf,
        .view_type = view_type,
        .mtl_texture_type = mtl_tex_type,
        .mtl_pixel_format = mtl_pixel_format,
        .sw_bc_mtl_fmt = sw_bc_mtl_fmt,
        .width = plane_bk->width,
        .height = plane_bk->height,
        .depth = 1u,
        .mip_levels = 1u,
        .array_length = 1u,
        .total_slices = 1u,
        .sample_count = 1u,
        .storage_mode = par->storage_mode,
        .usage = par->usage,
        .parent_user_swizzle = par->user_swizzle,
        .is_view = true,
        .can_linear_blit = par->can_linear_blit,
        .desc = *td,
    };
    return true;
  }

  if (mtl_pixel_format == 0u) mtl_pixel_format = par->mtl_pixel_format;
  if (!worker_resolve_tex_pixfmt_ext(w, mtl_pixel_format, mtl_tex_type, par->width, par->height,
                                     par->sw_bc_mtl_fmt != 0u, par->sw_astc_mtl_fmt != 0u,
                                     par->sw_astc_mtl_fmt != 0u
                                         ? (par->backing->sw_astc_is_bc7 ? 1 : 0)
                                         : -1,
                                     &pf, &sw_bc_mtl_fmt, &sw_astc_mtl_fmt, NULL) ||
      !kido_vk_map_texture_type(mtl_tex_type, &img_type, &view_type)) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                    "unsupported texture view format or type");
  }
  VkImageType par_img_type = VK_IMAGE_TYPE_2D;
  VkImageViewType par_view_type = VK_IMAGE_VIEW_TYPE_2D;
  if (!kido_vk_map_texture_type(par->mtl_texture_type, &par_img_type, &par_view_type) ||
      img_type != par_img_type) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL, "incompatible texture view image type");
  }
  if (par->sw_bc_mtl_fmt != 0u || sw_bc_mtl_fmt != 0u) {
    kido_vk_pixfmt_t log_par_pf, log_view_pf;
    if (par->sw_bc_mtl_fmt == 0u || sw_bc_mtl_fmt == 0u ||
        !kido_vk_map_pixel_format_ex(par->mtl_pixel_format, worker_fmt_flags(w), &log_par_pf) ||
        !kido_vk_map_pixel_format_ex(mtl_pixel_format, worker_fmt_flags(w), &log_view_pf) ||
        (log_view_pf.vk_format != log_par_pf.vk_format &&
         ((par->usage & 0x10u) == 0u ||
          !kido_vk_formats_view_compatible(&log_par_pf, &log_view_pf))) ||
        (pf.vk_format != par->pixfmt.vk_format &&
         !kido_vk_formats_view_compatible(&par->pixfmt, &pf))) {
      return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                      "incompatible texture view pixel format");
    }
  } else if (par->sw_astc_mtl_fmt != 0u || sw_astc_mtl_fmt != 0u) {
    if (par->sw_astc_mtl_fmt == 0u || sw_astc_mtl_fmt == 0u ||
        !kido_astc_formats_view_compatible(par->sw_astc_mtl_fmt, sw_astc_mtl_fmt) ||
        (mtl_pixel_format != par->mtl_pixel_format && (par->usage & 0x10u) == 0u) ||
        (pf.vk_format != par->pixfmt.vk_format &&
         !kido_vk_formats_view_compatible(&par->pixfmt, &pf))) {
      return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                      "incompatible ASTC texture view pixel format");
    }
  } else if (pf.is_a8_swizzle && !par->pixfmt.is_a8_swizzle &&
             par->pixfmt.vk_format == VK_FORMAT_R8_UNORM &&
             (par->usage & 0x10u) != 0u) {
    pf = par->pixfmt;
    a8_over_r8_view = true;
  } else if (pf.is_a8_swizzle != par->pixfmt.is_a8_swizzle ||
             (pf.vk_format != par->pixfmt.vk_format &&
              ((par->usage & 0x10u) == 0u ||
               !kido_vk_formats_view_compatible(&par->pixfmt, &pf)))) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                    "incompatible texture view pixel format");
  }
  if (v_mips == 0u || v_slices == 0u ||
      td->base_level >= par->mip_levels || v_mips > par->mip_levels - td->base_level ||
      td->base_slice >= par->total_slices || v_slices > par->total_slices - td->base_slice) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL, "invalid texture view range");
  }
  if (view_type == VK_IMAGE_VIEW_TYPE_CUBE &&
      (v_slices != 6u || !par->backing->is_cube_compatible ||
       par->width != par->height || par->backing->width != par->backing->height ||
       par->sample_count != 1u || par->backing->sample_count != 1u)) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                    "cube texture view requires cube-compatible 6-slice parent");
  }
  if (view_type == VK_IMAGE_VIEW_TYPE_CUBE_ARRAY &&
      (!w->has_image_cube_array || (v_slices % 6u) != 0 ||
       !par->backing->is_cube_compatible || par->width != par->height ||
       par->backing->width != par->backing->height ||
       par->sample_count != 1u || par->backing->sample_count != 1u)) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL, "invalid cube array texture view");
  }
  vk_image_backing_t *bk = par->backing;
  if (bk->ref_count == UINT32_MAX) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_NOMEM,
                    "texture backing reference limit reached");
  }
  bk->ref_count++;

  uint32_t w_out = par->width >> td->base_level;
  uint32_t h_out = par->height >> td->base_level;
  uint32_t d_out = par->depth >> td->base_level;
  if (w_out == 0u) w_out = 1u;
  if (h_out == 0u) h_out = 1u;
  if (d_out == 0u) d_out = 1u;

  *out = (vk_tex_resolved_t){
      .backing = bk,
      .pixfmt = pf,
      .view_type = view_type,
      .mtl_texture_type = mtl_tex_type,
      .mtl_pixel_format = mtl_pixel_format,
      .sw_bc_mtl_fmt = sw_bc_mtl_fmt,
      .sw_astc_mtl_fmt = sw_astc_mtl_fmt,
      .width = w_out,
      .height = h_out,
      .depth = d_out,
      .mip_levels = v_mips,
      .array_length = (mtl_tex_type == 5u || mtl_tex_type == 6u) ? (v_slices / 6u) : v_slices,
      .total_slices = v_slices,
      .sample_count = par->sample_count,
      .storage_mode = par->storage_mode,
      .usage = a8_over_r8_view ? (par->usage & ~(0x2u | 0x4u)) : par->usage,
      .base_level = par->base_level + td->base_level,
      .base_slice = par->base_slice + td->base_slice,
      .parent_user_swizzle = par->user_swizzle,
      .is_view = true,
      .a8_over_r8_view = a8_over_r8_view,
      .can_linear_blit = par->can_linear_blit,
      .desc = *td,
  };
  return true;
}

bool vk_tex_create_views_and_slot(worker_t *w,
                                  uint32_t client_id,
                                  uint64_t exact_handle,
                                  const vk_tex_resolved_t *res,
                                  vk_texture_t **out_tex,
                                  int32_t *err_code_out,
                                  const char **err_msg_out) {
  if (out_tex) *out_tex = NULL;
  if (!w || !res || !res->backing) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL, "invalid texture resolution state");
  }
  vk_image_backing_t *bk = res->backing;

  VkComponentMapping k_a8_sw = kido_vk_a8_swizzle();
  VkComponentMapping user_sw = k_vk_swizzle_identity;
  if (res->desc.flags & KMTL_TEX_DESC_FLAG_SWIZZLE) {
    VkComponentMapping req_sw = vk_tex_user_swizzle_from_desc(&res->desc);
    user_sw = res->is_view ? kido_vk_compose_swizzle(res->parent_user_swizzle, req_sw) : req_sw;
  } else if (res->is_view) {
    user_sw = res->parent_user_swizzle;
  }
  VkComponentMapping k_r8_as_a8_sw = {
      .r = VK_COMPONENT_SWIZZLE_ZERO,
      .g = VK_COMPONENT_SWIZZLE_ZERO,
      .b = VK_COMPONENT_SWIZZLE_ZERO,
      .a = VK_COMPONENT_SWIZZLE_R,
  };
  VkComponentMapping swizzle =
      res->a8_over_r8_view
          ? kido_vk_compose_swizzle(k_r8_as_a8_sw, user_sw)
          : (res->pixfmt.is_a8_swizzle ? kido_vk_compose_swizzle(k_a8_sw, user_sw) : user_sw);

  bool bgra_storage_fallback_view = false;
  if (res->pixfmt.vk_format == VK_FORMAT_B8G8R8A8_UNORM &&
      (bk->vk_usage & VK_IMAGE_USAGE_STORAGE_BIT)) {
    VkFormatProperties bgra_fp;
    vkGetPhysicalDeviceFormatProperties(w->phys_dev, VK_FORMAT_B8G8R8A8_UNORM, &bgra_fp);
    bgra_storage_fallback_view =
        vk_tex_bgra8_needs_rgba8_storage_fallback(w, res->pixfmt.vk_format,
                                                  bgra_fp.optimalTilingFeatures, NULL);
  }
  VkImageViewUsageCreateInfo sv_usage = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_USAGE_CREATE_INFO,
      .usage = res->a8_over_r8_view
                   ? (bk->vk_usage & VK_IMAGE_USAGE_SAMPLED_BIT)
                   : (bk->vk_usage & ~VK_IMAGE_USAGE_STORAGE_BIT),
  };
  bool strip_sv_storage =
      (res->a8_over_r8_view && (sv_usage.usage & VK_IMAGE_USAGE_SAMPLED_BIT) != 0u) ||
      (bgra_storage_fallback_view &&
       (sv_usage.usage & (VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT |
                          VK_IMAGE_USAGE_INPUT_ATTACHMENT_BIT)) != 0u);

  /* Sampled image views on combined depth-stencil must select a single aspect (DEPTH). */
  VkImageAspectFlags sample_aspect = res->pixfmt.is_depth     ? VK_IMAGE_ASPECT_DEPTH_BIT
                                     : res->pixfmt.is_stencil ? VK_IMAGE_ASPECT_STENCIL_BIT
                                                              : VK_IMAGE_ASPECT_COLOR_BIT;
  VkImageViewCreateInfo svci = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
      .pNext = strip_sv_storage ? &sv_usage : NULL,
      .image = bk->image,
      .viewType = res->view_type,
      .format = res->pixfmt.vk_format,
      .components = swizzle,
      .subresourceRange = {
          .aspectMask = sample_aspect,
          .baseMipLevel = res->base_level,
          .levelCount = res->mip_levels,
          .baseArrayLayer = res->base_slice,
          .layerCount = (res->mtl_texture_type == 7u) ? 1u : res->total_slices,
      },
  };
  VkImageView sample_view = VK_NULL_HANDLE;
  if (vkCreateImageView(w->device, &svci, NULL, &sample_view) != VK_SUCCESS) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL, "vkCreateImageView failed");
  }

  VkImageView attach_view = VK_NULL_HANDLE;
  if (!res->a8_over_r8_view && res->mip_levels == 1u && res->total_slices == 1u &&
      res->depth == 1u && res->view_type == VK_IMAGE_VIEW_TYPE_2D) {
    if (res->pixfmt.aspect_mask == sample_aspect && kido_vk_swizzle_is_identity(swizzle)) {
      attach_view = sample_view;
    } else {
      VkImageViewCreateInfo avci = svci;
      avci.components = k_vk_swizzle_identity;
      avci.subresourceRange.aspectMask = res->pixfmt.aspect_mask;
      if (vkCreateImageView(w->device, &avci, NULL, &attach_view) != VK_SUCCESS) {
        vkDestroyImageView(w->device, sample_view, NULL);
        return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL, "vkCreateImageView(attach) failed");
      }
    }
  }

  VkImageView storage_view = VK_NULL_HANDLE;
  if (bgra_storage_fallback_view) {
    VkImageViewUsageCreateInfo st_usage = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_USAGE_CREATE_INFO,
        .usage = VK_IMAGE_USAGE_STORAGE_BIT,
    };
    VkImageViewCreateInfo stci = svci;
    stci.pNext = &st_usage;
    stci.format = VK_FORMAT_R8G8B8A8_UNORM;
    stci.components = k_vk_swizzle_identity;
    if (vkCreateImageView(w->device, &stci, NULL, &storage_view) != VK_SUCCESS) {
      if (attach_view && attach_view != sample_view) {
        vkDestroyImageView(w->device, attach_view, NULL);
      }
      vkDestroyImageView(w->device, sample_view, NULL);
      return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                      "vkCreateImageView(storage) failed");
    }
  } else if (res->pixfmt.is_a8_swizzle && (bk->vk_usage & VK_IMAGE_USAGE_STORAGE_BIT)) {
    VkImageViewCreateInfo stci = svci;
    stci.pNext = NULL;
    stci.components = k_vk_swizzle_identity;
    if (vkCreateImageView(w->device, &stci, NULL, &storage_view) != VK_SUCCESS) {
      if (attach_view && attach_view != sample_view) {
        vkDestroyImageView(w->device, attach_view, NULL);
      }
      vkDestroyImageView(w->device, sample_view, NULL);
      return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL,
                      "vkCreateImageView(storage) failed");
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
      if (storage_view) vkDestroyImageView(w->device, storage_view, NULL);
      if (attach_view && attach_view != sample_view) vkDestroyImageView(w->device, attach_view, NULL);
      vkDestroyImageView(w->device, sample_view, NULL);
      return tex_fail(err_code_out, err_msg_out, KMTL_ERR_NOMEM, "host OOM");
    }
    w->textures = nt;
    w->textures_cap = ncap;
  }

  uint64_t handle = exact_handle;
  if (handle == 0u && !alloc_handle(w, false, &handle)) {
    if (storage_view) vkDestroyImageView(w->device, storage_view, NULL);
    if (attach_view && attach_view != sample_view) vkDestroyImageView(w->device, attach_view, NULL);
    vkDestroyImageView(w->device, sample_view, NULL);
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_NOMEM, "texture handle space exhausted");
  }

  vk_texture_t *t = &w->textures[idx];
  memset(t, 0, sizeof(*t));
  t->active = true;
  t->handle = handle;
  t->client_id = client_id;
  t->backing = bk;
  t->sample_view = sample_view;
  t->attach_view = attach_view;
  t->storage_view = storage_view;
  t->mtl_texture_type = res->mtl_texture_type;
  t->mtl_pixel_format = res->mtl_pixel_format;
  t->sw_bc_mtl_fmt = res->sw_bc_mtl_fmt;
  t->sw_astc_mtl_fmt = res->sw_astc_mtl_fmt;
  t->pixfmt = res->pixfmt;
  t->width = res->width;
  t->height = res->height;
  t->depth = res->depth;
  t->mip_levels = res->mip_levels;
  t->array_length = res->array_length;
  t->total_slices = res->total_slices;
  t->sample_count = res->sample_count;
  t->storage_mode = res->storage_mode;
  t->usage = res->usage;
  t->base_level = res->base_level;
  t->base_slice = res->base_slice;
  t->view_type = res->view_type;
  t->swizzle = swizzle;
  t->user_swizzle = user_sw;
  t->is_view = res->is_view;
  t->a8_over_r8_view = res->a8_over_r8_view;
  t->is_iosurface = res->is_iosurface;
  t->can_linear_blit = res->can_linear_blit;
  t->desc = res->desc;
  if (out_tex) *out_tex = t;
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

  vk_tex_resolved_t res;
  int32_t err_code = KMTL_ERR_INVAL;
  const char *err_msg = "failed creating texture";
  bool fatal = false;
  if ((td.flags & KMTL_TEX_DESC_FLAG_VIEW) != 0u) {
    vk_texture_t *parent = find_texture(w, td.parent_handle, req->client_id);
    if (!parent || !parent->backing) {
      return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown parent texture handle", out_cap);
    }
    vk_tex_parent_info_t pinfo;
    vk_tex_parent_info_from_tex(parent, &pinfo);
    if (!vk_tex_resolve_view_desc(w, &pinfo, &td, false, &res, &err_code, &err_msg)) {
      return send_err(w->sock_fd, err_code, err_msg, out_cap);
    }
  } else {
    if (!vk_tex_create_root_backing(w, &td, false, true, &res, &err_code, &err_msg, &fatal)) {
      send_err(w->sock_fd, err_code, err_msg, out_cap);
      return !fatal;
    }
  }

  vk_texture_t *t = NULL;
  if (!vk_tex_create_views_and_slot(w, req->client_id, 0u, &res, &t, &err_code, &err_msg)) {
    backing_release(w, res.backing);
    return send_err(w->sock_fd, err_code, err_msg, out_cap);
  }

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = t->handle;
  resp.arg0 = t->backing->allocated_bytes;
  resp.arg1 = ((uint64_t)t->mip_levels & 0xFFFFFFFFULL) |
              (((uint64_t)t->sample_count & 0xFFFFFFFFULL) << 32);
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
  uint32_t exp_bw = t->pixfmt.block_w;
  uint32_t exp_bb = t->pixfmt.block_bytes;
  if (t->sw_astc_mtl_fmt != 0u) {
    kido_vk_pixfmt_t astc_pf;
    if (kido_vk_map_pixel_format(t->sw_astc_mtl_fmt, false, &astc_pf)) {
      exp_bw = astc_pf.block_w;
      exp_bb = astc_pf.block_bytes;
    }
  }
  meta.bytes_per_row = kido_vk_iosurf_compute_bpr(t->width, exp_bw, exp_bb, (uint32_t)req->arg1);
  meta.texture_type = t->mtl_texture_type;
  meta.storage_mode = t->storage_mode;
  meta.usage = t->usage;
  meta.flags = (uint32_t)req->arg0;
  meta.sw_bc_mtl_fmt = t->sw_bc_mtl_fmt;
  meta.base_level = t->base_level;
  meta.level_count = t->mip_levels;
  meta.base_slice = t->base_slice;
  meta.slice_count = t->total_slices;
  uint32_t sw_flags = 0u;
  vk_tex_encode_user_swizzle(t->user_swizzle, &sw_flags, meta.swizzle);
  meta.has_swizzle = (sw_flags & KMTL_TEX_DESC_FLAG_SWIZZLE) != 0u;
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
  uint32_t effective_usage = 0u;
  if (!kido_vk_iosurf_attenuate_usage(entry->meta.usage, ir.usage_override, &effective_usage)) {
    return send_err(w->sock_fd, KMTL_ERR_PERM,
                    "IOSurface import usage_override exceeds exported grant", out_cap);
  }

  vk_image_backing_t *bk = (vk_image_backing_t *)entry->backing;
  uint32_t mtl_tex_type = entry->meta.texture_type;
  uint32_t bk_mips = bk->mip_levels ? bk->mip_levels : 1u;
  uint32_t bk_layers = bk->array_layers ? bk->array_layers : 1u;
  uint32_t base_level = entry->meta.base_level;
  uint32_t level_count = entry->meta.level_count ? entry->meta.level_count : bk_mips;
  uint32_t base_slice = (mtl_tex_type == 7u) ? 0u : entry->meta.base_slice;
  uint32_t total_slices =
      (mtl_tex_type == 7u)
          ? 1u
          : (entry->meta.slice_count ? entry->meta.slice_count : bk_layers);
  if (base_level >= bk_mips || level_count == 0u || level_count > bk_mips - base_level) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "IOSurface import mip range out of bounds", out_cap);
  }
  if (mtl_tex_type != 7u &&
      (base_slice >= bk_layers || total_slices == 0u || total_slices > bk_layers - base_slice)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "IOSurface import slice range out of bounds", out_cap);
  }
  if (bk->ref_count == UINT32_MAX) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "texture backing reference limit reached", out_cap);
  }
  uint32_t imp_w = (base_level < 32u) ? (bk->width >> base_level) : 0u;
  uint32_t imp_h = (base_level < 32u) ? (bk->height >> base_level) : 0u;
  uint32_t imp_d = (mtl_tex_type == 7u)
                       ? ((base_level < 32u) ? (bk->depth >> base_level) : 0u)
                       : 1u;
  if (imp_w == 0u) imp_w = 1u;
  if (imp_h == 0u) imp_h = 1u;
  if (imp_d == 0u) imp_d = 1u;
  uint32_t array_len = (mtl_tex_type == 5u || mtl_tex_type == 6u)
                           ? (total_slices / 6u ? total_slices / 6u : 1u)
                           : total_slices;
  VkImageType img_type = VK_IMAGE_TYPE_2D;
  VkImageViewType view_type = VK_IMAGE_VIEW_TYPE_2D;
  if (!kido_vk_map_texture_type(mtl_tex_type, &img_type, &view_type)) {
    view_type = VK_IMAGE_VIEW_TYPE_2D;
  }

  vk_tex_resolved_t res;
  memset(&res, 0, sizeof(res));
  res.backing = bk;
  res.pixfmt = bk->pixfmt;
  res.view_type = view_type;
  res.mtl_texture_type = mtl_tex_type;
  res.mtl_pixel_format = entry->meta.pixel_format;
  res.sw_bc_mtl_fmt = entry->meta.sw_bc_mtl_fmt;
  res.sw_astc_mtl_fmt = bk->sw_astc_mtl_fmt;
  if (bk->sw_astc_mtl_fmt != 0u && entry->meta.pixel_format != bk->create_desc.pixel_format) {
    if (!worker_resolve_tex_pixfmt_ext(w, entry->meta.pixel_format, mtl_tex_type, bk->width,
                                       bk->height, false, true, bk->sw_astc_is_bc7 ? 1 : 0,
                                       &res.pixfmt, NULL, &res.sw_astc_mtl_fmt, NULL) ||
        res.sw_astc_mtl_fmt == 0u) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL,
                      "incompatible software ASTC format on IOSurface import", out_cap);
    }
  }
  res.width = imp_w;
  res.height = imp_h;
  res.depth = imp_d;
  res.mip_levels = level_count;
  res.array_length = array_len;
  res.total_slices = total_slices;
  res.sample_count = bk->sample_count;
  res.storage_mode = entry->meta.storage_mode;
  res.usage = effective_usage;
  res.base_level = base_level;
  res.base_slice = base_slice;
  res.parent_user_swizzle = (VkComponentMapping){
      VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY,
      VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY,
  };
  res.is_view = (base_level != 0u || base_slice != 0u || level_count < bk_mips ||
                 total_slices < bk_layers || mtl_tex_type != bk->create_desc.texture_type ||
                 entry->meta.pixel_format != bk->create_desc.pixel_format);
  res.a8_over_r8_view = (entry->meta.pixel_format == MTL_FMT_A8_UNORM &&
                         !bk->pixfmt.is_a8_swizzle && bk->pixfmt.vk_format == VK_FORMAT_R8_UNORM);
  res.is_iosurface = true;
  res.can_linear_blit = entry->meta.can_linear_blit;
  res.desc = bk->create_desc;
  res.desc.texture_type = mtl_tex_type;
  res.desc.pixel_format = entry->meta.pixel_format;
  res.desc.width = imp_w;
  res.desc.height = imp_h;
  res.desc.depth = imp_d;
  res.desc.mipmap_level_count = level_count;
  res.desc.array_length = array_len;
  res.desc.base_level = base_level;
  res.desc.level_count = level_count;
  res.desc.base_slice = base_slice;
  res.desc.slice_count = total_slices;
  res.desc.usage = effective_usage;
  if (entry->meta.has_swizzle) {
    res.desc.flags |= KMTL_TEX_DESC_FLAG_SWIZZLE;
    memcpy(res.desc.swizzle, entry->meta.swizzle, sizeof(res.desc.swizzle));
  } else {
    res.desc.flags &= ~KMTL_TEX_DESC_FLAG_SWIZZLE;
  }

  bk->ref_count++;
  vk_texture_t *t = NULL;
  int32_t err_code = KMTL_ERR_INVAL;
  const char *err_msg = "IOSurface import failed";
  if (!vk_tex_create_views_and_slot(w, req->client_id, 0u, &res, &t, &err_code, &err_msg)) {
    backing_release(w, bk);
    return send_err(w->sock_fd, err_code, err_msg, out_cap);
  }

  int32_t ast = kido_vk_iosurf_attach_holder(&w->iosurfaces, entry, t->handle, req->client_id);
  if (ast != KMTL_OK) {
    destroy_texture_slot_now(w, t);
    return send_err(w->sock_fd, ast, "IOSurface import holder attach failed", out_cap);
  }

  struct kmtl_iosurface_info info;
  kido_vk_iosurf_fill_info(entry, &info);
  info.usage = effective_usage;
  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = t->handle;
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

bool vk_tex_sync_astc_subrect(worker_t *w,
                              vk_image_backing_t *bk,
                              uint32_t abs_slice,
                              uint32_t abs_mip,
                              uint32_t ox,
                              uint32_t oy,
                              uint32_t oz,
                              uint32_t rw,
                              uint32_t rh,
                              uint32_t rd,
                              bool *out_gpu_fatal) {
  if (out_gpu_fatal) *out_gpu_fatal = false;
  if (!w || !bk || !bk->astc_shadow || bk->sw_astc_mtl_fmt == 0u ||
      abs_mip >= bk->mip_levels || abs_mip >= 16u || rw == 0u || rh == 0u || rd == 0u) {
    return false;
  }
  uint32_t mw = bk->width >> abs_mip; if (!mw) mw = 1u;
  uint32_t mh = bk->height >> abs_mip; if (!mh) mh = 1u;
  if (ox >= mw || oy >= mh || rw > mw - ox || rh > mh - oy) return false;
  kido_vk_pixfmt_t astc_pf;
  if (!kido_vk_map_pixel_format(bk->sw_astc_mtl_fmt, false, &astc_pf) ||
      astc_pf.block_w == 0u || astc_pf.block_h == 0u) {
    return false;
  }
  uint32_t aox = ox - (ox % astc_pf.block_w);
  uint32_t aoy = oy - (oy % astc_pf.block_h);
  uint32_t ax1_astc = ox + rw + astc_pf.block_w - 1u;
  ax1_astc -= ax1_astc % astc_pf.block_w;
  if (ax1_astc > mw) ax1_astc = mw;
  uint32_t ay1_astc = oy + rh + astc_pf.block_h - 1u;
  ay1_astc -= ay1_astc % astc_pf.block_h;
  if (ay1_astc > mh) ay1_astc = mh;
  if (ax1_astc <= aox || ay1_astc <= aoy) return false;
  uint32_t eff_x = aox, eff_y = aoy, eff_w = ax1_astc - aox, eff_h = ay1_astc - aoy;
  uint64_t row_bytes = 0ULL, slab_unit_bytes = 0ULL, total_bytes = 0ULL;
  uint32_t row_step = 1u;

  if (bk->sw_astc_is_bc7) {
    uint32_t bx0 = eff_x & ~3u;
    uint32_t by0 = eff_y & ~3u;
    uint32_t ax1 = (eff_x + eff_w + 3u) & ~3u;
    if (ax1 > mw) ax1 = mw;
    uint32_t ay1 = (eff_y + eff_h + 3u) & ~3u;
    if (ay1 > mh) ay1 = mh;
    if (ax1 <= bx0 || ay1 <= by0) return false;
    eff_x = bx0;
    eff_y = by0;
    eff_w = ax1 - bx0;
    eff_h = ay1 - by0;
    uint64_t bbx = ((uint64_t)eff_w + 3ULL) / 4ULL;
    uint64_t bby = ((uint64_t)eff_h + 3ULL) / 4ULL;
    if (bbx > UINT64_MAX / 16ULL) return false;
    row_bytes = bbx * 16ULL;
    if (bby > UINT64_MAX / row_bytes) return false;
    uint64_t img_bytes = row_bytes * bby;
    if ((uint64_t)rd > UINT64_MAX / img_bytes) return false;
    total_bytes = img_bytes * (uint64_t)rd;
    slab_unit_bytes = row_bytes;
    row_step = 4u;
  } else {
    row_bytes = (uint64_t)eff_w * 4ULL;
    if ((uint64_t)eff_h > UINT64_MAX / row_bytes) return false;
    uint64_t img_bytes = row_bytes * (uint64_t)eff_h;
    if ((uint64_t)rd > UINT64_MAX / img_bytes) return false;
    total_bytes = img_bytes * (uint64_t)rd;
    slab_unit_bytes = row_bytes;
    row_step = 1u;
  }

  VkBuffer xfer_buf = w->xfer_staging_buf;
  VkDeviceMemory xfer_mem = VK_NULL_HANDLE;
  uint8_t *xfer_ptr = w->xfer_staging_ptr;
  uint64_t slab_cap = w->slot_staging_bytes;
  bool owned_tmp = false;
  if (slab_unit_bytes > slab_cap) {
    uint64_t tmp_alloc = align_up(slab_unit_bytes, 4096u);
    if (tmp_alloc == 0ULL || !vram_budget_allows(w, tmp_alloc)) return false;
    void *mapped = NULL;
    if (!alloc_host_visible_vk_buffer(w, tmp_alloc, &xfer_buf, &xfer_mem, &mapped)) return false;
    xfer_ptr = (uint8_t *)mapped;
    slab_cap = tmp_alloc;
    owned_tmp = true;
  }

  bool covers_full = backing_region_covers_full_mip(
      bk, abs_mip, eff_x, eff_y, oz, eff_w, eff_h, rd, abs_slice, 1u, VK_IMAGE_ASPECT_COLOR_BIT);
  VkCommandBuffer cb = w->aux_cmd_buf;
  VkFence fence = w->aux_fence;
  uint64_t max_touched = 0ULL;
  bool ok = true;

  if (!covers_full) {
    ok = ensure_backing_cleared_aux(w, bk, abs_mip, 1u);
  }

  if (ok && total_bytes <= slab_cap) {
    bool xok = bk->sw_astc_is_bc7
                   ? kido_astc_shadow_transcode_subrect_bc7(
                         bk->astc_shadow, abs_slice, abs_mip, eff_x, eff_y, oz, eff_w, eff_h, rd,
                         xfer_ptr, (size_t)total_bytes, row_bytes, 0ULL)
                   : kido_astc_shadow_decode_subrect_rgba8(
                         bk->astc_shadow, abs_slice, abs_mip, eff_x, eff_y, oz, eff_w, eff_h, rd,
                         xfer_ptr, (size_t)total_bytes, row_bytes, 0ULL);
    if (!xok) {
      ok = false;
    } else {
      max_touched = total_bytes;
      vkResetCommandBuffer(cb, 0);
      VkCommandBufferBeginInfo cbbi = {
          .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
          .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
      };
      ok = (vkBeginCommandBuffer(cb, &cbbi) == VK_SUCCESS);
      if (ok) {
        cmd_transition_image(w, cb, bk, abs_mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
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
            .imageOffset = {(int32_t)eff_x, (int32_t)eff_y, (int32_t)oz},
            .imageExtent = {eff_w, eff_h, rd},
        };
        vkCmdCopyBufferToImage(cb, xfer_buf, bk->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &reg);
        cmd_transition_image(w, cb, bk, abs_mip, 1u, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL);
        ok = submit_oneshot_sync_cmd(w, cb, fence);
      }
    }
  } else if (ok) {
    uint64_t total_units = ((uint64_t)eff_h + row_step - 1ULL) / row_step;
    uint64_t max_units = slab_cap / slab_unit_bytes;
    if (max_units == 0ULL) max_units = 1ULL;
    for (uint32_t z = 0u; z < rd && ok; z++) {
      for (uint64_t u = 0ULL; u < total_units && ok; ) {
        uint64_t cu = total_units - u;
        if (cu > max_units) cu = max_units;
        uint32_t y_off = (uint32_t)(u * row_step);
        uint64_t y_end = (u + cu) * row_step;
        if (y_end > (uint64_t)eff_h) y_end = (uint64_t)eff_h;
        uint32_t y_ext = (uint32_t)(y_end - y_off);
        uint64_t slab_bytes = cu * slab_unit_bytes;
        bool xok = bk->sw_astc_is_bc7
                       ? kido_astc_shadow_transcode_subrect_bc7(
                             bk->astc_shadow, abs_slice, abs_mip, eff_x, eff_y + y_off, oz + z,
                             eff_w, y_ext, 1u, xfer_ptr, (size_t)slab_bytes, row_bytes, 0ULL)
                       : kido_astc_shadow_decode_subrect_rgba8(
                             bk->astc_shadow, abs_slice, abs_mip, eff_x, eff_y + y_off, oz + z,
                             eff_w, y_ext, 1u, xfer_ptr, (size_t)slab_bytes, row_bytes, 0ULL);
        if (!xok) { ok = false; break; }
        if (slab_bytes > max_touched) max_touched = slab_bytes;
        vkResetCommandBuffer(cb, 0);
        VkCommandBufferBeginInfo cbbi = {
            .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
            .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
        };
        ok = (vkBeginCommandBuffer(cb, &cbbi) == VK_SUCCESS);
        if (ok) {
          cmd_transition_image(w, cb, bk, abs_mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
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
              .imageOffset = {(int32_t)eff_x, (int32_t)(eff_y + y_off), (int32_t)(oz + z)},
              .imageExtent = {eff_w, y_ext, 1u},
          };
          vkCmdCopyBufferToImage(cb, xfer_buf, bk->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &reg);
          if (z + 1u == rd && u + cu == total_units) {
            cmd_transition_image(w, cb, bk, abs_mip, 1u, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL);
          }
          ok = submit_oneshot_sync_cmd(w, cb, fence);
        }
        u += cu;
      }
    }
  }

  if (ok && covers_full) {
    bk->needs_clear_mip_mask &= ~(1u << abs_mip);
  }
  if (w->aux_gpu_fault && out_gpu_fatal) *out_gpu_fatal = true;
  bool gpu_idle = (!w->aux_gpu_fault || vkDeviceWaitIdle(w->device) == VK_SUCCESS);
  if (gpu_idle) {
    if (max_touched > 0ULL) memset(xfer_ptr, 0, (size_t)max_touched);
    if (owned_tmp) {
      vkUnmapMemory(w->device, xfer_mem);
      vkDestroyBuffer(w->device, xfer_buf, NULL);
      vkFreeMemory(w->device, xfer_mem, NULL);
    }
  }
  return ok;
}

bool vk_tex_materialize_slot_astc(worker_t *w, const vk_cmd_slot_t *slot, bool *out_gpu_fatal) {
  if (out_gpu_fatal) *out_gpu_fatal = false;
  if (!w || !slot || slot->n_used_texs == 0u || w->has_texture_compression_astc_ldr) return true;
  bool drained = false;
  for (size_t i = 0u; i < slot->n_used_texs; i++) {
    size_t tidx = slot->used_tex_idx[i];
    if (tidx >= w->textures_cap || !w->textures[tidx].active) continue;
    vk_image_backing_t *bk = w->textures[tidx].backing;
    if (!bk || !bk->astc_shadow) continue;
    uint32_t dmask = kido_astc_shadow_dirty_mip_mask(bk->astc_shadow);
    if (dmask == 0u) continue;
    /* Retire only in-flight GPU slots (never call drain_all_inflight here, which would re-enter
     * deferred_cb_drain_all when materializing inside a deferred CB execution!). */
    if (!drained && w->slots_in_flight > 0) {
      while (w->slots_in_flight > 0) {
        if (!retire_oldest_slot(w, NULL)) {
          if (out_gpu_fatal) *out_gpu_fatal = true;
          return false;
        }
      }
      drained = true;
      if (tidx >= w->textures_cap || !w->textures[tidx].active) continue;
      bk = w->textures[tidx].backing;
      if (!bk || !bk->astc_shadow) continue;
    }
    uint32_t slices = bk->array_layers ? bk->array_layers : 1u;
    uint32_t mips = bk->mip_levels ? bk->mip_levels : 1u;
    for (uint32_t m = 0u; m < mips && m < 16u; m++) {
      if ((dmask & (1u << m)) == 0u) continue;
      uint32_t mw = 0u, mh = 0u, md = 0u;
      if (!kido_astc_shadow_subimg_dims(bk->astc_shadow, m, &mw, &mh, &md, NULL, NULL, NULL)) {
        return false;
      }
      for (uint32_t s = 0u; s < slices; s++) {
        bool is_dirty = false;
        (void)kido_astc_shadow_get_subimg(bk->astc_shadow, s, m, NULL, NULL, NULL, &is_dirty);
        if (!is_dirty) continue;
        bool gpu_fatal = false;
        if (!vk_tex_sync_astc_subrect(w, bk, s, m, 0u, 0u, 0u, mw, mh, md, &gpu_fatal)) {
          if (out_gpu_fatal) *out_gpu_fatal = gpu_fatal;
          return false;
        }
        (void)kido_astc_shadow_set_subimg_dirty(bk->astc_shadow, s, m, false);
      }
    }
  }
  return true;
}

static void stage_tex_upload_rows(const vk_texture_t *t,
                                  VkImageAspectFlags copy_aspect,
                                  const uint8_t *src,
                                  uint8_t *dst,
                                  uint32_t width,
                                  uint64_t blocks_h,
                                  uint32_t depth,
                                  uint64_t min_row,
                                  uint64_t stage_row,
                                  uint64_t bpr,
                                  uint64_t bpi) {
  bool cvt_f32_to_d24 =
      (t->pixfmt.is_d32s8_fallback_d24s8 && copy_aspect == VK_IMAGE_ASPECT_DEPTH_BIT);
  for (uint32_t z = 0u; z < depth; z++) {
    const uint8_t *slice_src = src + (uint64_t)z * bpi;
    for (uint64_t row = 0ULL; row < blocks_h; row++) {
      if (t->pixfmt.is_xr10) {
        kido_vk_xr10_to_rgba16f(t->mtl_pixel_format, slice_src + row * bpr,
                                (uint16_t *)dst, width);
        dst += stage_row;
      } else if (t->pixfmt.is_a8_swizzle) {
        kido_vk_a8_to_rgba8(slice_src + row * bpr, dst, width);
        dst += stage_row;
      } else if (cvt_f32_to_d24) {
        kido_vk_f32_to_d24_unorm(slice_src + row * bpr, dst, width);
        dst += min_row;
      } else {
        memcpy(dst, slice_src + row * bpr, (size_t)min_row);
        dst += min_row;
      }
    }
  }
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

  if (t->sw_astc_mtl_fmt != 0u && t->backing->astc_shadow != NULL) {
    kido_vk_pixfmt_t astc_pf;
    if (!kido_vk_map_pixel_format(t->sw_astc_mtl_fmt, false, &astc_pf)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid software ASTC format", out_cap);
    }
    uint64_t astc_min_row = 0ULL;
    uint64_t avail = is_upload ? ((uint64_t)in_len - sizeof(rr)) : (uint64_t)out_cap;
    if (rr.data_len > avail ||
        !kido_vk_validate_tex_region(t->width, t->height, t->depth, t->mip_levels, t->total_slices,
                                     &astc_pf, &rr, rr.data_len, &astc_min_row)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "transfer bounds exceed ASTC texture or payload",
                      out_cap);
    }
    uint32_t abs_mip = t->base_level + rr.mipmap_level;
    uint32_t abs_slice = (t->mtl_texture_type == 7u) ? 0u : (t->base_slice + rr.slice);
    if (!is_upload) {
      if (w->deferred_cb_len > 0u && !drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
      t = find_texture(w, req->handle, req->client_id);
      if (!t || !t->backing || !t->backing->astc_shadow) {
        return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown texture handle", out_cap);
      }
      uint8_t *out_buf = (uint8_t *)calloc(1u, (size_t)(rr.data_len ? rr.data_len : 1ULL));
      if (!out_buf) {
        return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM reading ASTC shadow", out_cap);
      }
      bool ok = kido_astc_shadow_read_region(
          t->backing->astc_shadow, abs_slice, abs_mip, rr.x, rr.y, rr.z, rr.width, rr.height,
          rr.depth, out_buf, (size_t)rr.data_len, rr.bytes_per_row, rr.bytes_per_image);
      if (!ok) {
        free(out_buf);
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "ASTC shadow readback failed", out_cap);
      }
      struct kmtl_resp_hdr resp = {0};
      resp.status = KMTL_OK;
      bool sent = send_resp(w->sock_fd, resp, out_buf, (uint32_t)rr.data_len, out_cap);
      free(out_buf);
      return sent;
    }

    if ((t->backing->inflight_refs > 0u || w->deferred_cb_len > 0u
         || kido_vk_seamless_has_inflight_backing(w, t->backing)
        ) &&
        !drain_inflight_for_backing(w, t->backing)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
    t = find_texture(w, req->handle, req->client_id);
    if (!t || !t->backing || !t->backing->astc_shadow) {
      return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown texture handle", out_cap);
    }
    uint64_t max_sh = vk_astc_shadow_budget_cap(w, t->backing->astc_shadow);
    uint64_t delta = 0ULL;
    if (!kido_astc_shadow_write_region(
            t->backing->astc_shadow, abs_slice, abs_mip, rr.x, rr.y, rr.z, rr.width, rr.height,
            rr.depth, in_payload + sizeof(rr), (size_t)rr.data_len, rr.bytes_per_row,
            rr.bytes_per_image, max_sh, &delta)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "ASTC shadow write failed or exceeds quota",
                      out_cap);
    }
    w->tex_vram_bytes += delta;

    bool was_dirty = false;
    (void)kido_astc_shadow_get_subimg(t->backing->astc_shadow, abs_slice, abs_mip, NULL, NULL,
                                      NULL, &was_dirty);
    bool gpu_fatal = false;
    bool ok = false;
    if (was_dirty) {
      uint32_t mw = 0u, mh = 0u, md = 0u;
      if (kido_astc_shadow_subimg_dims(t->backing->astc_shadow, abs_mip, &mw, &mh, &md, NULL,
                                       NULL, NULL)) {
        ok = vk_tex_sync_astc_subrect(w, t->backing, abs_slice, abs_mip, 0u, 0u, 0u, mw, mh, md,
                                      &gpu_fatal);
        if (ok) (void)kido_astc_shadow_set_subimg_dirty(t->backing->astc_shadow, abs_slice, abs_mip, false);
      }
    } else {
      ok = vk_tex_sync_astc_subrect(w, t->backing, abs_slice, abs_mip, rr.x, rr.y, rr.z, rr.width,
                                    rr.height, rr.depth, &gpu_fatal);
    }
    if (!ok) {
      (void)kido_astc_shadow_set_subimg_dirty(t->backing->astc_shadow, abs_slice, abs_mip, true);
      send_err(w->sock_fd, gpu_fatal ? KMTL_ERR_GPU : KMTL_ERR_INVAL,
               "software ASTC texture upload failed", out_cap);
      return !gpu_fatal;
    }
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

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
    if ((t->backing->inflight_refs > 0u || w->deferred_cb_len > 0u
         || kido_vk_seamless_has_inflight_backing(w, t->backing)
        ) &&
        !drain_inflight_for_backing(w, t->backing)) {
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

  uint64_t blocks_h = ((uint64_t)rr.height + t->pixfmt.block_h - 1ULL) / t->pixfmt.block_h;
  uint64_t stage_row = min_row;
  if (t->pixfmt.is_xr10) {
    stage_row = (uint64_t)rr.width * 8ULL;
  } else if (t->pixfmt.is_a8_swizzle) {
    stage_row = (uint64_t)rr.width * 4ULL;
  }
  if (stage_row > UINT64_MAX / blocks_h || stage_row * blocks_h > UINT64_MAX / rr.depth) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "texture transfer size overflow", out_cap);
  }
  uint64_t packed_bytes = stage_row * blocks_h * rr.depth;
  if (packed_bytes == 0 || packed_bytes > KMTL_MAX_IN_PAYLOAD) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid texture transfer size", out_cap);
  }

  uint32_t abs_mip = t->pixfmt.is_ycbcr_2p ? 0u : (t->base_level + rr.mipmap_level);
  uint32_t abs_slice = (t->mtl_texture_type == 7u || t->pixfmt.is_ycbcr_2p)
                           ? 0u
                           : (t->base_slice + rr.slice);
  bool full_upload = is_upload &&
                     backing_region_covers_full_mip(xfer_bk, abs_mip, rr.x, rr.y, rr.z,
                                                    rr.width, rr.height, rr.depth,
                                                    abs_slice, 1u, copy_aspect);
  bool needs_aux_clear = (!full_upload &&
                          (xfer_bk->needs_clear_mip_mask & (1u << abs_mip)) != 0u &&
                          (xfer_bk->pixfmt.is_compressed || xfer_bk->sample_count > 1u ||
                           ((xfer_bk->pixfmt.is_depth || xfer_bk->pixfmt.is_stencil) &&
                            xfer_bk->img_type == VK_IMAGE_TYPE_3D)));

  /* Pipelined asynchronous upload fast path: avoids draining unrelated in-flight GPU work and
   * eliminates CPU fence stalls on consecutive replaceRegion uploads. */
  if (is_upload && w->deferred_cb_len == 0u && w->has_sync2 && w->pfn_cmd_pipeline_barrier2 &&
      packed_bytes <= w->slot_staging_bytes && !needs_aux_clear) {
    if (!poll_retire_completed(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
    ptrdiff_t tidx = find_texture_idx(w, req->handle, req->client_id);
    if (tidx < 0 || !w->textures[tidx].backing) {
      return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown texture handle", out_cap);
    }
    t = &w->textures[tidx];
    xfer_bk = (t->pixfmt.is_ycbcr_2p && rr.slice == 1u) ? t->backing->plane1_backing : t->backing;
    if (!xfer_bk) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "missing texture backing", out_cap);
    }
    bool slot_budget_ok = (w->max_inflight_cmds == 0u || w->slots_in_flight < w->max_inflight_cmds);
    vk_cmd_slot_t *slot = slot_budget_ok ? cmd_slot_acquire_for_client(w, req->client_id) : NULL;
    if (slot) {
      if (slot_ensure_staging(w, slot) &&
          slot_push_size(&slot->used_tex_idx, &slot->n_used_texs, &slot->cap_used_texs, (size_t)tidx)) {
        slot_prepare_staging_for_client(w, slot, req->client_id);
        const uint8_t *src = in_payload + sizeof(rr);
        uint64_t bpr = rr.bytes_per_row ? rr.bytes_per_row : min_row;
        uint64_t bpi = rr.bytes_per_image ? rr.bytes_per_image : (bpr * blocks_h);
        stage_tex_upload_rows(t, copy_aspect, src, slot->staging_ptr, rr.width, blocks_h,
                              rr.depth, min_row, stage_row, bpr, bpi);
        slot_note_staging_write(slot, packed_bytes);

        VkImageLayout saved_layout = xfer_bk->mip_layouts[abs_mip];
        vk_sync_state_t saved_sync = xfer_bk->mip_sync[abs_mip];
        uint32_t saved_clear_mask = xfer_bk->needs_clear_mip_mask;
        if (full_upload) xfer_bk->needs_clear_mip_mask &= ~(1u << abs_mip);

        VkCommandBuffer cb = slot->cmd_buf;
        vkResetCommandBuffer(cb, 0);
        VkCommandBufferBeginInfo cbbi = {
            .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
            .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
        };
        bool aok = (vkBeginCommandBuffer(cb, &cbbi) == VK_SUCCESS);
        if (aok && !full_upload) {
          aok = cmd_ensure_backing_cleared(w, cb, xfer_bk, abs_mip, 1u, slot);
        }
        if (aok) {
          cmd_transition_image(w, cb, xfer_bk, abs_mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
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
          vkCmdCopyBufferToImage(cb, slot->staging_buf, xfer_bk->image,
                                 VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &reg);
          vk_barrier_batch_t post_bb;
          vk_barrier_batch_init(&post_bb);
          vk_barrier_image_access(
              w, cb, &post_bb, xfer_bk, abs_mip, 1u, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
              VK_PIPELINE_STAGE_2_VERTEX_SHADER_BIT | VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT |
                  VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT,
              VK_ACCESS_2_SHADER_SAMPLED_READ_BIT, false, 0ULL, false);
          vk_barrier_batch_flush(w, cb, &post_bb);
          aok = (vkEndCommandBuffer(cb) == VK_SUCCESS);
        }
        if (aok) {
          uint64_t now_ns = monotonic_ns();
          vkResetFences(w->device, 1, &slot->fence);
          VkSubmitInfo si = {
              .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
              .commandBufferCount = 1,
              .pCommandBuffers = &cb,
          };
          aok = (vkQueueSubmit(w->queue, 1, &si, slot->fence) == VK_SUCCESS);
          if (aok) {
            slot_export_sync_fd(w, slot);
            w->stats.queue_submits++;
            w->last_submit_ns = now_ns;
            slot->in_flight = true;
            slot->is_chunk_part = true;
            slot->has_gpu_cmd = true;
            slot->had_timestamps = false;
            slot->queue_handle = 0ULL;
            slot->client_id = req->client_id;
            slot->queue_seq = 0ULL;
            slot->submit_ns = now_ns;
            slot_pin_tex_backing(w, (size_t)tidx);
            inflight_push(w, slot);
            struct kmtl_resp_hdr resp = {0};
            resp.status = KMTL_OK;
            return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
          }
        }
        xfer_bk->mip_layouts[abs_mip] = saved_layout;
        xfer_bk->mip_sync[abs_mip] = saved_sync;
        xfer_bk->needs_clear_mip_mask = saved_clear_mask;
        slot_destroy_deferred(w, slot);
        cmd_slot_release_idle(w, slot);
        send_err(w->sock_fd, KMTL_ERR_GPU, "async texture upload GPU command failed", out_cap);
        return false;
      }
      cmd_slot_release_idle(w, slot);
    }
  }

  /* Selective drain: wait only for in-flight slots touching this texture backing (and any deferred CBs). */
  if ((xfer_bk->inflight_refs > 0u || w->deferred_cb_len > 0u
       || kido_vk_seamless_has_inflight_backing(w, xfer_bk)
      ) &&
      !drain_inflight_for_backing(w, xfer_bk)) {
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

  /* Zero-clear shared staging slice prior to readback; uploads overwrite every byte in [0, packed_bytes). */
  if (!owned_tmp && !is_upload) {
    memset(xfer_ptr, 0, (size_t)packed_bytes);
  }
  if (is_upload) {
    const uint8_t *src = in_payload + sizeof(rr);
    uint64_t bpr = rr.bytes_per_row ? rr.bytes_per_row : min_row;
    uint64_t bpi = rr.bytes_per_image ? rr.bytes_per_image : (bpr * blocks_h);
    stage_tex_upload_rows(t, copy_aspect, src, xfer_ptr, rr.width, blocks_h,
                          rr.depth, min_row, stage_row, bpr, bpi);
  }

  bool ok = true;
  if (full_upload) {
    xfer_bk->needs_clear_mip_mask &= ~(1u << abs_mip);
  } else if (needs_aux_clear) {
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
      if (ok) {
        /* Oneshot fence completed: all prior GPU accesses on this mip are globally finished. */
        memset(&xfer_bk->mip_sync[abs_mip], 0, sizeof(xfer_bk->mip_sync[abs_mip]));
      }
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
    bool cvt_d24_to_f32 = (t->pixfmt.is_d32s8_fallback_d24s8 &&
                           copy_aspect == VK_IMAGE_ASPECT_DEPTH_BIT);
    bool mask_d24_top = (!cvt_d24_to_f32 &&
                         xfer_bk->vk_format == VK_FORMAT_D24_UNORM_S8_UINT &&
                         copy_aspect == VK_IMAGE_ASPECT_DEPTH_BIT);
    for (uint32_t z = 0; z < rr.depth; z++) {
      uint8_t *slice_dst = out_buf + (uint64_t)z * bpi;
      for (uint64_t row = 0; row < blocks_h; row++) {
        uint8_t *rdst = slice_dst + row * bpr;
        if (t->pixfmt.is_xr10) {
          kido_vk_rgba16f_to_xr10(t->mtl_pixel_format, (const uint16_t *)src, rdst, rr.width);
          src += stage_row;
        } else if (t->pixfmt.is_a8_swizzle) {
          kido_vk_rgba8_to_a8(src, rdst, rr.width);
          src += stage_row;
        } else if (cvt_d24_to_f32) {
          kido_vk_d24_unorm_to_f32(src, rdst, rr.width);
          src += min_row;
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

bool vk_create_sampler_with_handle(worker_t *w,
                                   uint32_t client_id,
                                   uint64_t exact_handle,
                                   const struct kmtl_sampler_desc *sd,
                                   uint64_t *out_handle,
                                   int32_t *err_code_out,
                                   const char **err_msg_out) {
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
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL, "invalid sampler descriptor fields");
  }
  if (sd->s_address_mode == 4u || sd->t_address_mode == 4u || sd->r_address_mode == 4u) {
    border = VK_BORDER_COLOR_FLOAT_TRANSPARENT_BLACK;
  }

  bool unnorm = (sd->normalized_coordinates == 0u);
  VkFilter min_f = (sd->min_filter == 1u) ? VK_FILTER_LINEAR : VK_FILTER_NEAREST;
  VkFilter mag_f = (sd->mag_filter == 1u) ? VK_FILTER_LINEAR : VK_FILTER_NEAREST;
  VkSamplerMipmapMode mip_m = (sd->mip_filter == 2u) ? VK_SAMPLER_MIPMAP_MODE_LINEAR : VK_SAMPLER_MIPMAP_MODE_NEAREST;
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
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_NOMEM, "vkCreateSampler failed");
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
      return tex_fail(err_code_out, err_msg_out, KMTL_ERR_NOMEM, "host OOM");
    }
    w->samplers = ns;
    w->samplers_cap = ncap;
  }

  uint64_t handle = exact_handle;
  if (handle == 0u && !alloc_handle(w, false, &handle)) {
    vkDestroySampler(w->device, samp, NULL);
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_NOMEM, "sampler handle space exhausted");
  }
  vk_sampler_t *s = &w->samplers[idx];
  memset(s, 0, sizeof(*s));
  s->active = true;
  s->handle = handle;
  s->client_id = client_id;
  s->sampler = samp;
  s->desc = *sd;
  if (out_handle) *out_handle = handle;
  return true;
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

  uint64_t handle = 0u;
  int32_t err_code = KMTL_ERR_INVAL;
  const char *err_msg = "failed creating sampler";
  if (!vk_create_sampler_with_handle(w, req->client_id, 0u, &sd, &handle, &err_code, &err_msg)) {
    return send_err(w->sock_fd, err_code, err_msg, out_cap);
  }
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

bool vk_create_depth_stencil_with_handle(worker_t *w,
                                         uint32_t client_id,
                                         uint64_t exact_handle,
                                         const struct kmtl_depth_stencil_desc *dsd,
                                         uint64_t *out_handle,
                                         int32_t *err_code_out,
                                         const char **err_msg_out) {
  VkCompareOp dcmp;
  if (!kido_vk_map_compare_op(dsd->depth_compare_function, &dcmp)) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL, "invalid depth compare function");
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
  if (dsd->has_front_stencil && !map_stencil_desc(&dsd->front_stencil, &front)) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL, "invalid front stencil descriptor");
  }
  if (dsd->has_back_stencil && !map_stencil_desc(&dsd->back_stencil, &back)) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_INVAL, "invalid back stencil descriptor");
  }

  size_t idx = w->depth_stencils_cap;
  for (size_t i = 0; i < w->depth_stencils_cap; i++) {
    if (!w->depth_stencils[i].active) { idx = i; break; }
  }
  if (idx == w->depth_stencils_cap) {
    size_t ncap = 0u;
    vk_depth_stencil_t *nd = (vk_depth_stencil_t *)safe_grow_array(
        w->depth_stencils, w->depth_stencils_cap, 32u, sizeof(*nd), &ncap, true);
    if (!nd) {
      return tex_fail(err_code_out, err_msg_out, KMTL_ERR_NOMEM, "host OOM");
    }
    w->depth_stencils = nd;
    w->depth_stencils_cap = ncap;
  }

  uint64_t handle = exact_handle;
  if (handle == 0u && !alloc_handle(w, false, &handle)) {
    return tex_fail(err_code_out, err_msg_out, KMTL_ERR_NOMEM,
                    "depth-stencil handle space exhausted");
  }
  vk_depth_stencil_t *d = &w->depth_stencils[idx];
  memset(d, 0, sizeof(*d));
  d->active = true;
  d->handle = handle;
  d->client_id = client_id;
  d->depth_compare = dcmp;
  d->depth_write = (dsd->depth_write_enabled != 0u);
  d->depth_test = d->depth_write || (dcmp != VK_COMPARE_OP_ALWAYS);
  d->stencil_test = (dsd->has_front_stencil != 0u) || (dsd->has_back_stencil != 0u);
  d->front = front;
  d->back = back;
  d->desc = *dsd;
  if (out_handle) *out_handle = handle;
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

  uint64_t handle = 0u;
  int32_t err_code = KMTL_ERR_INVAL;
  const char *err_msg = "failed creating depth-stencil state";
  if (!vk_create_depth_stencil_with_handle(w, req->client_id, 0u, &dsd, &handle, &err_code, &err_msg)) {
    return send_err(w->sock_fd, err_code, err_msg, out_cap);
  }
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

bool alloc_swapchain_texture_with_handle(worker_t *w,
                                         uint32_t client_id,
                                         uint64_t exact_handle,
                                         uint32_t width,
                                         uint32_t height,
                                         uint32_t mtl_pf,
                                         bool framebuffer_only,
                                         uint64_t *out_handle,
                                         vk_texture_t **out_tex) {
  if (!w || (!out_handle && !out_tex)) return false;
  if (out_tex) *out_tex = NULL;
  kido_vk_pixfmt_t pf;
  if (!kido_vk_map_pixel_format_ex(mtl_pf, worker_fmt_flags(w), &pf) || pf.is_depth || pf.is_stencil ||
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
  bool bgra_storage_mutable = false;
  bool bgra_storage_ext_usage = false;
  if (!framebuffer_only) {
    if (vk_tex_bgra8_needs_rgba8_storage_fallback(w, pf.vk_format, feats,
                                                  &bgra_storage_ext_usage)) {
      vk_usage |= VK_IMAGE_USAGE_STORAGE_BIT;
      bgra_storage_mutable = true;
    } else if (feats & VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT) {
      vk_usage |= VK_IMAGE_USAGE_STORAGE_BIT;
    }
  }

  struct kmtl_texture_desc td;
  memset(&td, 0, sizeof(td));
  td.texture_type = 2u; /* MTLTextureType2D */
  td.pixel_format = mtl_pf;
  td.width = width;
  td.height = height;
  td.depth = 1u;
  td.mipmap_level_count = 1u;
  td.sample_count = 1u;
  td.array_length = 1u;
  td.storage_mode = framebuffer_only ? KMTL_STORAGE_MODE_PRIVATE : KMTL_STORAGE_MODE_SHARED;
  td.usage = framebuffer_only ? 0x5u : 0x7u;

  VkImageCreateFlags create_flags = 0u;
  if (bgra_storage_mutable) create_flags |= VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT;
  if (bgra_storage_ext_usage) create_flags |= VK_IMAGE_CREATE_EXTENDED_USAGE_BIT;

  VkImageCreateInfo ici = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
      .flags = create_flags,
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
  vk_image_backing_t *bk = NULL;
  if (!alloc_image_backing_raw(w, &ici, &pf, 1u, 0u, false, false, &td, &bk, NULL, NULL, NULL)) {
    return false;
  }

  vk_tex_resolved_t res;
  memset(&res, 0, sizeof(res));
  res.backing = bk;
  res.pixfmt = pf;
  res.view_type = VK_IMAGE_VIEW_TYPE_2D;
  res.mtl_texture_type = 2u;
  res.mtl_pixel_format = mtl_pf;
  res.width = width;
  res.height = height;
  res.depth = 1u;
  res.mip_levels = 1u;
  res.array_length = 1u;
  res.total_slices = 1u;
  res.sample_count = 1u;
  res.storage_mode = td.storage_mode;
  res.usage = td.usage;
  res.parent_user_swizzle = (VkComponentMapping){
      VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY,
      VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY,
  };
  res.can_linear_blit = (feats & VK_FORMAT_FEATURE_BLIT_SRC_BIT) &&
                        (feats & VK_FORMAT_FEATURE_BLIT_DST_BIT) &&
                        (feats & VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT);
  res.desc = td;

  vk_texture_t *t = NULL;
  if (!vk_tex_create_views_and_slot(w, client_id, exact_handle, &res, &t, NULL, NULL)) {
    backing_release(w, bk);
    return false;
  }
  if (out_handle) *out_handle = t->handle;
  if (out_tex) *out_tex = t;
  return true;
}

bool alloc_swapchain_texture(worker_t *w,
                                    uint32_t client_id,
                                    uint32_t width,
                                    uint32_t height,
                                    uint32_t mtl_pf,
                                    bool framebuffer_only,
                                    uint64_t *out_handle) {
  return alloc_swapchain_texture_with_handle(
      w, client_id, 0u, width, height, mtl_pf, framebuffer_only, out_handle, NULL);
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
    if (w->deferred_cb_len > 0u && !drain_all_inflight(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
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
        if (w->deferred_cb_len > 0u && !drain_all_inflight(w)) {
          send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
          return false;
        }
        s = kmtl_surface_find(&w->surfaces, req->handle, req->client_id);
        if (!s) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown surface handle", out_cap);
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
      vk_texture_t *tx_check = find_texture(w, tex_h, req->client_id);
      if (!tx_check) {
        return send_err(w->sock_fd, KMTL_ERR_INVALID_HANDLE, "unknown direct present texture handle", out_cap);
      }
      if (!texture_is_presentable(tx_check)) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "texture format or sample count not presentable", out_cap);
      }
    } else {
      if (!kmtl_surface_validate_present(s, pr.drawable_id, &sidx, &tex_h)) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid drawable_id for present", out_cap);
      }
      vk_texture_t *tx_check = find_texture(w, tex_h, req->client_id);
      if (!texture_is_presentable(tx_check)) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "drawable texture format or sample count not presentable", out_cap);
      }
      if (!kmtl_surface_begin_present(s, pr.drawable_id, &sidx, &tex_h, &sgen)) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid drawable_id for present", out_cap);
      }
    }

    worker_web_rb_harvest(w, false);
    if (!poll_retire_completed(w)) {
      if (!direct_tex) {
        kmtl_surface_t *sf = kmtl_surface_find(&w->surfaces, req->handle, req->client_id);
        if (sf) (void)kmtl_surface_finish_present(sf, sidx, sgen);
      }
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }

    s = kmtl_surface_find(&w->surfaces, req->handle, req->client_id);
    vk_texture_t *tx = find_texture(w, tex_h, req->client_id);
    if (tx) {
      (void)present_texture(w, tx, VK_NULL_HANDLE, NULL, 0u,
                            KIDO_PRESENT_KMS | KIDO_PRESENT_WEB, NULL);
      if (w->seamless.enabled) {
        kido_vk_seamless_record_display_present(w, tx);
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

bool texture_is_presentable(const vk_texture_t *tx) {
  if (!tx || !tx->active || !tx->backing || tx->backing->image == VK_NULL_HANDLE) return false;
  if (tx->width == 0u || tx->height == 0u) return false;
  if (tx->backing->img_type != VK_IMAGE_TYPE_2D) return false;
  if (tx->sample_count > 1u || tx->backing->sample_count > 1u) return false;
  if (tx->pixfmt.is_compressed || tx->pixfmt.is_ycbcr_2p ||
      tx->pixfmt.is_depth || tx->pixfmt.is_stencil ||
      tx->pixfmt.is_uint || tx->pixfmt.is_sint) {
    return false;
  }
  if (tx->backing->aspect_mask != VK_IMAGE_ASPECT_COLOR_BIT) return false;
  if (tx->pixfmt.block_bytes == 0u) return false;
  return true;
}

static void present_record_web_copy(worker_t *w,
                                    VkCommandBuffer cb,
                                    vk_texture_t *tx,
                                    VkBuffer dst_buf,
                                    bool use_blit) {
  uint32_t src_mip = tx->base_level;
  uint32_t src_layer = tx->base_slice;
  VkBufferImageCopy reg = {
      .bufferOffset = 0,
      .bufferRowLength = 0,
      .bufferImageHeight = 0,
      .imageSubresource = {
          .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
          .mipLevel = use_blit ? 0u : src_mip,
          .baseArrayLayer = use_blit ? 0u : src_layer,
          .layerCount = 1u,
      },
      .imageOffset = {0, 0, 0},
      .imageExtent = {tx->width, tx->height, 1u},
  };
  if (use_blit) {
    VkPipelineStageFlags dst_src_stage =
        (w->web_blit_layout == VK_IMAGE_LAYOUT_UNDEFINED) ? VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT
                                                          : VK_PIPELINE_STAGE_TRANSFER_BIT;
    VkAccessFlags dst_src_access =
        (w->web_blit_layout == VK_IMAGE_LAYOUT_UNDEFINED) ? 0u : VK_ACCESS_TRANSFER_READ_BIT;
    VkImageMemoryBarrier b_dst = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
        .srcAccessMask = dst_src_access,
        .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
        .oldLayout = w->web_blit_layout,
        .newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
        .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .image = w->web_blit_img,
        .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0u, 1u, 0u, 1u},
    };
    vkCmdPipelineBarrier(cb, dst_src_stage, VK_PIPELINE_STAGE_TRANSFER_BIT, 0u,
                         0u, NULL, 0u, NULL, 1u, &b_dst);
    VkImageBlit blit = {
        .srcSubresource = {
            .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
            .mipLevel = src_mip,
            .baseArrayLayer = src_layer,
            .layerCount = 1u,
        },
        .srcOffsets = {{0, 0, 0}, {(int32_t)tx->width, (int32_t)tx->height, 1}},
        .dstSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
        .dstOffsets = {{0, 0, 0}, {(int32_t)tx->width, (int32_t)tx->height, 1}},
    };
    vkCmdBlitImage(cb, tx->backing->image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                   w->web_blit_img, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                   1u, &blit, VK_FILTER_NEAREST);
    VkImageMemoryBarrier b_src = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
        .dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT,
        .oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
        .newLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
        .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .image = w->web_blit_img,
        .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0u, 1u, 0u, 1u},
    };
    vkCmdPipelineBarrier(cb, VK_PIPELINE_STAGE_TRANSFER_BIT,
                         VK_PIPELINE_STAGE_TRANSFER_BIT, 0u,
                         0u, NULL, 0u, NULL, 1u, &b_src);
    w->web_blit_layout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
    vkCmdCopyImageToBuffer(cb, w->web_blit_img, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                           dst_buf, 1u, &reg);
  } else {
    vkCmdCopyImageToBuffer(cb, tx->backing->image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                           dst_buf, 1u, &reg);
  }
  vk_aux_mem_barrier(
      w, cb,
      VK_PIPELINE_STAGE_2_TRANSFER_BIT,
      VK_ACCESS_2_TRANSFER_WRITE_BIT,
      VK_PIPELINE_STAGE_2_HOST_BIT,
      VK_ACCESS_2_HOST_READ_BIT,
      VK_PIPELINE_STAGE_TRANSFER_BIT,
      VK_ACCESS_TRANSFER_WRITE_BIT,
      VK_PIPELINE_STAGE_HOST_BIT,
      VK_ACCESS_HOST_READ_BIT);
}

_Static_assert(KIDO_MTL_FMT_RGBA8_UNORM == MTL_FMT_RGBA8_UNORM, "MTL_FMT_RGBA8_UNORM mismatch");
_Static_assert(KIDO_MTL_FMT_RGBA8_SRGB == MTL_FMT_RGBA8_SRGB, "MTL_FMT_RGBA8_SRGB mismatch");
_Static_assert(KIDO_MTL_FMT_BGRA8_UNORM == MTL_FMT_BGRA8_UNORM, "MTL_FMT_BGRA8_UNORM mismatch");
_Static_assert(KIDO_MTL_FMT_BGRA8_SRGB == MTL_FMT_BGRA8_SRGB, "MTL_FMT_BGRA8_SRGB mismatch");

bool present_texture(worker_t *w,
                     vk_texture_t *tx,
                     VkCommandBuffer cb,
                     vk_cmd_slot_t *slot,
                     uint64_t enc_id,
                     uint32_t flags,
                     bool *out_any_gpu_cmd) {
  if (!w || !texture_is_presentable(tx)) return false;

  if ((flags & KIDO_PRESENT_KMS) != 0u && w->kms.enabled) {
    if (tx->backing->needs_clear_mip_mask & 1u) {
      (void)ensure_backing_cleared_aux(w, tx->backing, 0u, 1u);
    }
    tx->backing->ref_count++;
    (void)kido_vk_kms_present(&w->kms,
                              tx->backing->image,
                              tx->backing->vk_format,
                              tx->width,
                              tx->height,
                              &tx->backing->mip_layouts[0],
                              tx->backing,
                              w->has_sync2,
                              w->pfn_cmd_pipeline_barrier2,
                              worker_fence_timeout_ns(w));
    tx->backing->mip_sync[0].epoch = w->sync_epoch;
    tx->backing->mip_sync[0].prev_read_stages |= VK_PIPELINE_STAGE_2_TRANSFER_BIT;
  }

  if ((flags & KIDO_PRESENT_WEB) == 0u) return true;

  bool sync_web = false;
  bool want_web_rb = kido_vk_display_should_readback(&w->display,
                                                     monotonic_ns(),
                                                     w->kms.enabled,
                                                     (cb == VK_NULL_HANDLE) ? &sync_web : NULL);
  if (!want_web_rb) return true;

  bool direct_4bpp = kido_vk_present_can_direct_4bpp(
      tx->mtl_pixel_format,
      tx->pixfmt.is_a8_swizzle,
      tx->pixfmt.is_xr10,
      kido_vk_backing_block_bytes(&tx->backing->pixfmt));
  bool use_blit =
      kido_vk_present_allow_rgba8_blit(direct_4bpp,
                                       tx->backing->pixfmt.is_uint,
                                       tx->backing->pixfmt.is_sint) &&
      worker_web_blit_prepare(w, tx->width, tx->height, tx->backing->vk_format);
  uint64_t stage_bpp = use_blit ? 4ULL : (uint64_t)kido_vk_backing_block_bytes(&tx->pixfmt);
  uint32_t wire_pf =
      use_blit
          ? MTL_FMT_RGBA8_UNORM
          : (tx->pixfmt.is_xr10
                 ? MTL_FMT_RGBA16_FLOAT
                 : (tx->pixfmt.is_a8_swizzle ? MTL_FMT_RGBA8_UNORM : tx->mtl_pixel_format));
  uint64_t row_bytes = (uint64_t)tx->width * stage_bpp;
  uint64_t total_bytes = row_bytes * (uint64_t)tx->height;
  uint64_t cap_limit = w->display.map_base ? (uint64_t)w->display.max_slot_bytes : 0ULL;
  if (total_bytes == 0ULL || total_bytes > cap_limit || total_bytes > (uint64_t)UINT32_MAX) {
    return true;
  }
  uint64_t need_alloc = align_up(total_bytes, 4096u);

  if (cb != VK_NULL_HANDLE && slot != NULL) {
    if (need_alloc > 0ULL && slot->present_rb.cap < need_alloc) {
      free_cached_readback_vk_buffer(w, &slot->present_rb);
      (void)alloc_cached_readback_vk_buffer(w, need_alloc, &slot->present_rb);
    }
    if (slot->present_rb.buf && slot->present_rb.ptr && slot->present_rb.cap >= total_bytes) {
      if (!cmd_ensure_backing_cleared(w, cb, tx->backing, tx->base_level, 1u, slot)) {
        return false;
      }
      vk_barrier_batch_t pbb;
      vk_barrier_batch_init(&pbb);
      vk_barrier_image_access(w, cb, &pbb, tx->backing, tx->base_level, 1u,
                              VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                              VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                              VK_ACCESS_2_TRANSFER_READ_BIT,
                              false, enc_id, false);
      vk_barrier_batch_flush(w, cb, &pbb);
      present_record_web_copy(w, cb, tx, slot->present_rb.buf, use_blit);
      slot->present_width = tx->width;
      slot->present_height = tx->height;
      slot->present_mtl_pf = wire_pf;
      slot->present_bpr = (uint32_t)row_bytes;
      slot->present_data_len = (uint32_t)total_bytes;
      if (out_any_gpu_cmd) *out_any_gpu_cmd = true;
    }
    return true;
  }

  uint32_t ridx = w->web_rb_next & 1u;
  if (w->web_rb[ridx].pending) {
    uint64_t to_ns = worker_fence_timeout_ns(w);
    if (vkWaitForFences(w->device, 1u, &w->web_rb[ridx].fence, VK_TRUE, to_ns) != VK_SUCCESS) {
      /* Keep pending=true so an in-flight readback buffer is never resized or reused early. */
      return true;
    }
    if (w->web_rb[ridx].rb.ptr && w->web_rb[ridx].data_len > 0u) {
      if (sync_cached_readback_for_cpu(w, &w->web_rb[ridx].rb, (size_t)w->web_rb[ridx].data_len)) {
        (void)kido_vk_display_publish(&w->display,
                                      w->web_rb[ridx].width,
                                      w->web_rb[ridx].height,
                                      w->web_rb[ridx].mtl_pf,
                                      w->web_rb[ridx].bpr,
                                      w->web_rb[ridx].rb.ptr,
                                      (size_t)w->web_rb[ridx].data_len,
                                      w->web_rb[ridx].timestamp_us);
        if (!finish_cached_readback_cpu(w, &w->web_rb[ridx].rb)) {
          free_cached_readback_vk_buffer(w, &w->web_rb[ridx].rb);
        }
      }
    }
    if (w->web_rb[ridx].src_backing) {
      backing_release(w, w->web_rb[ridx].src_backing);
      w->web_rb[ridx].src_backing = NULL;
    }
    w->web_rb[ridx].pending = false;
  }
  if (!w->web_rb[ridx].cmd_buf) {
    VkCommandBufferAllocateInfo cbai = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        .commandPool = w->cmd_pool,
        .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
        .commandBufferCount = 1u,
    };
    (void)vkAllocateCommandBuffers(w->device, &cbai, &w->web_rb[ridx].cmd_buf);
  }
  if (!w->web_rb[ridx].fence) {
    VkFenceCreateInfo fci = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
    (void)vkCreateFence(w->device, &fci, NULL, &w->web_rb[ridx].fence);
  }
  if (need_alloc > 0ULL && w->web_rb[ridx].rb.cap < need_alloc) {
    free_cached_readback_vk_buffer(w, &w->web_rb[ridx].rb);
    (void)alloc_cached_readback_vk_buffer(w, need_alloc, &w->web_rb[ridx].rb);
  }
  if (w->web_rb[ridx].cmd_buf && w->web_rb[ridx].fence &&
      w->web_rb[ridx].rb.buf && w->web_rb[ridx].rb.ptr && w->web_rb[ridx].rb.cap >= total_bytes) {
    VkCommandBuffer rcb = w->web_rb[ridx].cmd_buf;
    vkResetFences(w->device, 1u, &w->web_rb[ridx].fence);
    vkResetCommandBuffer(rcb, 0u);
    VkCommandBufferBeginInfo cbbi = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
        .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
    };
    if (vkBeginCommandBuffer(rcb, &cbbi) == VK_SUCCESS) {
      if (cmd_ensure_backing_cleared(w, rcb, tx->backing, tx->base_level, 1u, NULL)) {
        cmd_transition_image(w, rcb, tx->backing, tx->base_level, 1u,
                             VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL);
        present_record_web_copy(w, rcb, tx, w->web_rb[ridx].rb.buf, use_blit);
        cmd_transition_image(w, rcb, tx->backing, tx->base_level, 1u,
                             VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL);
        if (vkEndCommandBuffer(rcb) == VK_SUCCESS) {
          VkSubmitInfo si = {
              .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
              .commandBufferCount = 1u,
              .pCommandBuffers = &rcb,
          };
          if (vkQueueSubmit(w->queue, 1u, &si, w->web_rb[ridx].fence) == VK_SUCCESS) {
            w->stats.queue_submits++;
            tx->backing->ref_count++;
            w->web_rb[ridx].src_backing = tx->backing;
            w->web_rb[ridx].width = tx->width;
            w->web_rb[ridx].height = tx->height;
            w->web_rb[ridx].mtl_pf = wire_pf;
            w->web_rb[ridx].bpr = (uint32_t)row_bytes;
            w->web_rb[ridx].data_len = (uint32_t)total_bytes;
            w->web_rb[ridx].timestamp_us = monotonic_ns() / 1000ULL;
            w->web_rb[ridx].pending = true;
            w->web_rb_next++;
            if (sync_web) {
              worker_web_rb_harvest(w, true);
            }
          }
        }
      }
    }
  }
  return true;
}

bool worker_web_blit_prepare(worker_t *w, uint32_t width, uint32_t height, VkFormat src_fmt) {
  if (!w || !w->device || !w->phys_dev || width == 0u || height == 0u) return false;
  if (!w->web_blit_checked) {
    VkFormatProperties dp = {0};
    vkGetPhysicalDeviceFormatProperties(w->phys_dev, VK_FORMAT_R8G8B8A8_UNORM, &dp);
    VkFormatFeatureFlags need = VK_FORMAT_FEATURE_BLIT_DST_BIT | VK_FORMAT_FEATURE_TRANSFER_SRC_BIT;
    w->web_blit_supported = (dp.optimalTilingFeatures & need) == need;
    w->web_blit_checked = true;
  }
  if (!w->web_blit_supported) return false;

  VkFormatProperties sp = {0};
  vkGetPhysicalDeviceFormatProperties(w->phys_dev, src_fmt, &sp);
  if ((sp.optimalTilingFeatures & VK_FORMAT_FEATURE_BLIT_SRC_BIT) == 0u) return false;

  if (w->web_blit_img != VK_NULL_HANDLE && w->web_blit_w == width && w->web_blit_h == height) {
    return true;
  }

  worker_web_rb_harvest(w, true);
  if (w->slots_in_flight > 0u) {
    (void)drain_all_inflight(w);
  }
  if (w->web_rb[0].pending || w->web_rb[1].pending || w->slots_in_flight > 0u) {
    return false;
  }
  if (w->web_blit_img != VK_NULL_HANDLE) {
    vkDestroyImage(w->device, w->web_blit_img, NULL);
    w->web_blit_img = VK_NULL_HANDLE;
  }
  if (w->web_blit_mem != VK_NULL_HANDLE) {
    vkFreeMemory(w->device, w->web_blit_mem, NULL);
    w->web_blit_mem = VK_NULL_HANDLE;
  }
  w->web_blit_w = 0u;
  w->web_blit_h = 0u;
  w->web_blit_layout = VK_IMAGE_LAYOUT_UNDEFINED;

  VkImageCreateInfo ici = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
      .imageType = VK_IMAGE_TYPE_2D,
      .format = VK_FORMAT_R8G8B8A8_UNORM,
      .extent = {width, height, 1u},
      .mipLevels = 1u,
      .arrayLayers = 1u,
      .samples = VK_SAMPLE_COUNT_1_BIT,
      .tiling = VK_IMAGE_TILING_OPTIMAL,
      .usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
      .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
  };
  VkImage img = VK_NULL_HANDLE;
  if (vkCreateImage(w->device, &ici, NULL, &img) != VK_SUCCESS) return false;
  VkMemoryRequirements mr = {0};
  vkGetImageMemoryRequirements(w->device, img, &mr);
  int mt = find_memory_type(&w->mem_props, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
  if (mt < 0) mt = find_memory_type(&w->mem_props, mr.memoryTypeBits, 0u);
  if (mt < 0) {
    vkDestroyImage(w->device, img, NULL);
    return false;
  }
  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .allocationSize = mr.size,
      .memoryTypeIndex = (uint32_t)mt,
  };
  VkDeviceMemory mem = VK_NULL_HANDLE;
  if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS ||
      vkBindImageMemory(w->device, img, mem, 0u) != VK_SUCCESS) {
    if (mem != VK_NULL_HANDLE) vkFreeMemory(w->device, mem, NULL);
    vkDestroyImage(w->device, img, NULL);
    return false;
  }
  w->web_blit_img = img;
  w->web_blit_mem = mem;
  w->web_blit_w = width;
  w->web_blit_h = height;
  w->web_blit_layout = VK_IMAGE_LAYOUT_UNDEFINED;
  return true;
}

void worker_web_rb_harvest(worker_t *w, bool wait_all) {
  if (!w || !w->device) return;
  /* Harvest in submission order (oldest slot first) so latest_seq never moves backward. */
  uint32_t oldest = w->web_rb_next & 1u;
  uint32_t order[2] = {oldest, oldest ^ 1u};
  uint64_t to_ns = worker_fence_timeout_ns(w);
  for (uint32_t i = 0u; i < 2u; i++) {
    uint32_t idx = order[i];
    if (!w->web_rb[idx].pending) continue;
    bool ready = false;
    if (wait_all) {
      ready = (vkWaitForFences(w->device, 1u, &w->web_rb[idx].fence, VK_TRUE, to_ns) == VK_SUCCESS);
    } else {
      ready = (vkGetFenceStatus(w->device, w->web_rb[idx].fence) == VK_SUCCESS);
    }
    if (!ready) {
      break;
    }
    if (w->web_rb[idx].rb.ptr && w->web_rb[idx].data_len > 0u) {
      if (sync_cached_readback_for_cpu(w, &w->web_rb[idx].rb, (size_t)w->web_rb[idx].data_len)) {
        (void)kido_vk_display_publish(&w->display,
                                      w->web_rb[idx].width,
                                      w->web_rb[idx].height,
                                      w->web_rb[idx].mtl_pf,
                                      w->web_rb[idx].bpr,
                                      w->web_rb[idx].rb.ptr,
                                      (size_t)w->web_rb[idx].data_len,
                                      w->web_rb[idx].timestamp_us);
        if (!finish_cached_readback_cpu(w, &w->web_rb[idx].rb)) {
          free_cached_readback_vk_buffer(w, &w->web_rb[idx].rb);
        }
      }
    }
    if (w->web_rb[idx].src_backing) {
      backing_release(w, w->web_rb[idx].src_backing);
      w->web_rb[idx].src_backing = NULL;
    }
    w->web_rb[idx].pending = false;
  }
}

void worker_web_rb_destroy(worker_t *w) {
  if (!w || !w->device) return;
  worker_web_rb_harvest(w, true);
  if (w->web_rb[0].pending || w->web_rb[1].pending) {
    (void)vkDeviceWaitIdle(w->device);
    worker_web_rb_harvest(w, true);
  }
  for (uint32_t i = 0u; i < 2u; i++) {
    if (w->web_rb[i].src_backing) {
      backing_release(w, w->web_rb[i].src_backing);
      w->web_rb[i].src_backing = NULL;
    }
    free_cached_readback_vk_buffer(w, &w->web_rb[i].rb);
    if (w->web_rb[i].fence) vkDestroyFence(w->device, w->web_rb[i].fence, NULL);
    if (w->web_rb[i].cmd_buf && w->cmd_pool) {
      vkFreeCommandBuffers(w->device, w->cmd_pool, 1u, &w->web_rb[i].cmd_buf);
    }
    memset(&w->web_rb[i], 0, sizeof(w->web_rb[i]));
    vk_readback_buf_init(&w->web_rb[i].rb);
  }
  if (w->web_blit_img) {
    vkDestroyImage(w->device, w->web_blit_img, NULL);
    w->web_blit_img = VK_NULL_HANDLE;
  }
  if (w->web_blit_mem) {
    vkFreeMemory(w->device, w->web_blit_mem, NULL);
    w->web_blit_mem = VK_NULL_HANDLE;
  }
  w->web_blit_w = 0u;
  w->web_blit_h = 0u;
  w->web_blit_layout = VK_IMAGE_LAYOUT_UNDEFINED;
}

void surface_drop_tex_cb(uint64_t tex_handle, void *ctx) {
  worker_t *w = (worker_t *)ctx;
  if (!w || tex_handle == 0u) return;
  for (size_t i = 0; i < w->textures_cap; i++) {
    if (w->textures[i].active && !w->textures[i].pending_destroy &&
        w->textures[i].handle == tex_handle) {
      destroy_texture_slot(w, &w->textures[i]);
      return;
    }
  }
}


ptrdiff_t find_texture_idx(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return -1;
  uint32_t bkt = kido_handle_cache_bucket(h, cid, 1023u);
  uint32_t *ways = w->tex_idx_cache[bkt];
  for (uint32_t way = 0u; way < 2u; way++) {
    uint32_t ent = ways[way];
    if (ent == 0u) continue;
    size_t idx = (size_t)(ent - 1u);
    if (idx < w->textures_cap && w->textures[idx].active &&
        (!w->textures[idx].pending_destroy || w->recording_deferred_cb) &&
        w->textures[idx].handle == h && w->textures[idx].client_id == cid) {
      if (way == 1u) {
        ways[1] = ways[0];
        ways[0] = ent;
      }
      return (ptrdiff_t)idx;
    }
  }
  for (size_t i = 0; i < w->textures_cap; i++) {
    if (w->textures[i].active &&
        (!w->textures[i].pending_destroy || w->recording_deferred_cb) &&
        w->textures[i].handle == h && w->textures[i].client_id == cid) {
      if (i < (size_t)(UINT32_MAX - 1u)) {
        ways[1] = ways[0];
        ways[0] = (uint32_t)(i + 1u);
      }
      return (ptrdiff_t)i;
    }
  }
  return -1;
}

vk_texture_t *find_texture(worker_t *w, uint64_t h, uint32_t cid) {
  ptrdiff_t idx = find_texture_idx(w, h, cid);
  return idx >= 0 ? &w->textures[idx] : NULL;
}

ptrdiff_t find_sampler_idx(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return -1;
  uint32_t bkt = kido_handle_cache_bucket(h, cid, 255u);
  uint32_t *ways = w->samp_idx_cache[bkt];
  for (uint32_t way = 0u; way < 2u; way++) {
    uint32_t ent = ways[way];
    if (ent == 0u) continue;
    size_t idx = (size_t)(ent - 1u);
    if (idx < w->samplers_cap && w->samplers[idx].active &&
        (!w->samplers[idx].pending_destroy || w->recording_deferred_cb) &&
        w->samplers[idx].handle == h && w->samplers[idx].client_id == cid) {
      if (way == 1u) {
        ways[1] = ways[0];
        ways[0] = ent;
      }
      return (ptrdiff_t)idx;
    }
  }
  for (size_t i = 0; i < w->samplers_cap; i++) {
    if (w->samplers[i].active &&
        (!w->samplers[i].pending_destroy || w->recording_deferred_cb) &&
        w->samplers[i].handle == h && w->samplers[i].client_id == cid) {
      if (i < (size_t)(UINT32_MAX - 1u)) {
        ways[1] = ways[0];
        ways[0] = (uint32_t)(i + 1u);
      }
      return (ptrdiff_t)i;
    }
  }
  return -1;
}

vk_sampler_t *find_sampler(worker_t *w, uint64_t h, uint32_t cid) {
  ptrdiff_t idx = find_sampler_idx(w, h, cid);
  return idx >= 0 ? &w->samplers[idx] : NULL;
}

ptrdiff_t find_depth_stencil_idx(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return -1;
  for (size_t i = 0; i < w->depth_stencils_cap; i++) {
    if (w->depth_stencils[i].active &&
        (!w->depth_stencils[i].pending_destroy || w->recording_deferred_cb) &&
        w->depth_stencils[i].handle == h && w->depth_stencils[i].client_id == cid) {
      return (ptrdiff_t)i;
    }
  }
  return -1;
}

vk_depth_stencil_t *find_depth_stencil(worker_t *w, uint64_t h, uint32_t cid) {
  ptrdiff_t idx = find_depth_stencil_idx(w, h, cid);
  return idx >= 0 ? &w->depth_stencils[idx] : NULL;
}


size_t count_client_textures(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->textures_cap; i++)
    if (w->textures[i].active && w->textures[i].client_id == cid) n++;
  return n;
}

size_t count_client_samplers(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->samplers_cap; i++)
    if (w->samplers[i].active && w->samplers[i].client_id == cid) n++;
  return n;
}

size_t count_client_depth_stencils(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->depth_stencils_cap; i++)
    if (w->depth_stencils[i].active && w->depth_stencils[i].client_id == cid) n++;
  return n;
}

