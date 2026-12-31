/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_commit_internal.h"

void render_enc_set_default_ds(vk_depth_stencil_t *ds) {
  memset(ds, 0, sizeof(*ds));
  ds->depth_compare = VK_COMPARE_OP_ALWAYS;
  ds->depth_write = false;
  ds->depth_test = false;
  ds->stencil_test = false;
  VkStencilOpState def_st = {
      .failOp = VK_STENCIL_OP_KEEP,
      .passOp = VK_STENCIL_OP_KEEP,
      .depthFailOp = VK_STENCIL_OP_KEEP,
      .compareOp = VK_COMPARE_OP_ALWAYS,
      .compareMask = 0xFFFFFFFFu,
      .writeMask = 0xFFFFFFFFu,
      .reference = 0,
  };
  ds->front = def_st;
  ds->back = def_st;
}

void render_enc_reset(vk_render_enc_state_t *rs,
                      uint32_t rt_w,
                      uint32_t rt_h,
                      uint32_t eff_color_count,
                      bool has_depth,
                      bool has_stencil) {
  memset(rs, 0, sizeof(*rs));
  rs->active = true;
  rs->cur_rpso_idx = -1;
  rs->rt_w = rt_w;
  rs->rt_h = rt_h;
  rs->eff_color_count = eff_color_count;
  rs->has_depth = has_depth;
  rs->has_stencil = has_stencil;
  rs->num_viewports = 1u;
  rs->viewports[0] = (struct kmtl_viewport_data){0.0, 0.0, (double)rt_w, (double)rt_h, 0.0, 1.0};
  rs->num_scissors = 1u;
  rs->scissors[0] = (struct kmtl_scissor_data){0u, 0u, rt_w, rt_h};
  rs->dirty_mask = KMTL_DIRTY_ALL;
  rs->bound_pipe = VK_NULL_HANDLE;
  rs->bound_pipe_layout = VK_NULL_HANDLE;
  rs->bound_ds_layout[0] = VK_NULL_HANDLE;
  rs->bound_ds_layout[1] = VK_NULL_HANDLE;
  rs->dirty_buf_mask[0] = ~0u;
  rs->dirty_buf_mask[1] = ~0u;
  rs->dirty_tex_mask[0] = ~0u;
  rs->dirty_tex_mask[1] = ~0u;
  rs->dirty_samp_mask[0] = ~0u;
  rs->dirty_samp_mask[1] = ~0u;
  rs->bound_topo_class = UINT32_MAX;
  rs->bound_topo = (VkPrimitiveTopology)UINT32_MAX;
  rs->bound_prim_restart = -1;
  rs->bound_vp_sc_cnt = 0u;
  rs->bound_vb_mask = 0u;
  rs->bound_idx_buf = VK_NULL_HANDLE;
  rs->bound_idx_off = 0u;
  rs->bound_idx_type = (VkIndexType)UINT32_MAX;
  render_enc_set_default_ds(&rs->ds);
  for (uint32_t st = 0; st < 2u; st++) {
    for (uint32_t i = 0; i < KMTL_MAX_BUFFER_SLOTS; i++) rs->buf_idx[st][i] = -1;
    for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_TEXTURES; i++) rs->tex_idx[st][i] = -1;
    for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_SAMPLERS; i++) rs->samp_idx[st][i] = -1;
  }
}

bool stage_has_bindings(const kido_spv_info_t *spv, uint32_t target_set, uint32_t extra_buf_mask) {
  if (extra_buf_mask != 0u) return true;
  if (!spv) return false;
  for (uint32_t i = 0; i < spv->num_bindings; i++) {
    if (spv->bindings[i].set == target_set) return true;
  }
  return false;
}

static bool record_gpu_subalign_copy(worker_t *w,
                                     vk_cmd_slot_t *slot,
                                     const vk_buffer_t *vb,
                                     uint64_t src_off,
                                     uint64_t dst_off,
                                     uint64_t copy_len) {
  if (!w || !slot || !vb || !vb->active || vb->buffer == VK_NULL_HANDLE ||
      slot->staging_buf == VK_NULL_HANDLE || slot->cmd_buf == VK_NULL_HANDLE ||
      copy_len == 0ULL ||
      src_off > vb->aligned_len || copy_len > vb->aligned_len - src_off ||
      dst_off > w->slot_staging_bytes || copy_len > w->slot_staging_bytes - dst_off) {
    return false;
  }

  VkCommandBuffer cb = slot->cmd_buf;
  if (w->has_sync2 && w->pfn_cmd_pipeline_barrier2) {
    VkBufferMemoryBarrier2 pre = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER_2,
        .srcStageMask = VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT,
        .srcAccessMask = VK_ACCESS_2_MEMORY_WRITE_BIT,
        .dstStageMask = VK_PIPELINE_STAGE_2_COPY_BIT,
        .dstAccessMask = VK_ACCESS_2_TRANSFER_READ_BIT,
        .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .buffer = vb->buffer,
        .offset = src_off,
        .size = copy_len,
    };
    VkDependencyInfo pre_dep = {
        .sType = VK_STRUCTURE_TYPE_DEPENDENCY_INFO,
        .bufferMemoryBarrierCount = 1u,
        .pBufferMemoryBarriers = &pre,
    };
    w->pfn_cmd_pipeline_barrier2(cb, &pre_dep);
  } else {
    VkBufferMemoryBarrier pre = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_MEMORY_WRITE_BIT,
        .dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT,
        .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .buffer = vb->buffer,
        .offset = src_off,
        .size = copy_len,
    };
    vkCmdPipelineBarrier(cb, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT,
                         0u, 0u, NULL, 1u, &pre, 0u, NULL);
  }

  VkBufferCopy region = {
      .srcOffset = src_off,
      .dstOffset = dst_off,
      .size = copy_len,
  };
  vkCmdCopyBuffer(cb, vb->buffer, slot->staging_buf, 1u, &region);

  if (w->has_sync2 && w->pfn_cmd_pipeline_barrier2) {
    VkBufferMemoryBarrier2 post = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER_2,
        .srcStageMask = VK_PIPELINE_STAGE_2_COPY_BIT,
        .srcAccessMask = VK_ACCESS_2_TRANSFER_WRITE_BIT,
        .dstStageMask = VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT |
                        VK_PIPELINE_STAGE_2_VERTEX_SHADER_BIT |
                        VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT,
        .dstAccessMask = VK_ACCESS_2_SHADER_READ_BIT | VK_ACCESS_2_UNIFORM_READ_BIT,
        .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .buffer = slot->staging_buf,
        .offset = dst_off,
        .size = copy_len,
    };
    VkDependencyInfo post_dep = {
        .sType = VK_STRUCTURE_TYPE_DEPENDENCY_INFO,
        .bufferMemoryBarrierCount = 1u,
        .pBufferMemoryBarriers = &post,
    };
    w->pfn_cmd_pipeline_barrier2(cb, &post_dep);
  } else {
    VkBufferMemoryBarrier post = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
        .dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_UNIFORM_READ_BIT,
        .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .buffer = slot->staging_buf,
        .offset = dst_off,
        .size = copy_len,
    };
    vkCmdPipelineBarrier(cb, VK_PIPELINE_STAGE_TRANSFER_BIT,
                         VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT |
                             VK_PIPELINE_STAGE_VERTEX_SHADER_BIT |
                             VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT,
                         0u, 0u, NULL, 1u, &post, 0u, NULL);
  }
  return true;
}

static bool resolve_buf_desc_info(worker_t *w,
                                  vk_cmd_slot_t *slot,
                                  VkPipelineBindPoint bind_point,
                                  const kido_spv_info_t *spv,
                                  bool is_binary,
                                  bool has_immediate,
                                  VkDescriptorType desc_type,
                                  uint32_t slot_idx,
                                  ptrdiff_t bidx,
                                  uint64_t raw_off,
                                  uint64_t *io_staging_cursor,
                                  VkDescriptorBufferInfo *out_info) {
  if (bidx < 0 || (size_t)bidx >= w->buffers_cap) return false;
  const vk_buffer_t *vb = &w->buffers[bidx];
  if (!vb->active) return false;

  uint64_t desc_off = raw_off;
  uint64_t req_align = (desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER)
                           ? w->props.limits.minUniformBufferOffsetAlignment
                           : w->staging_align;
  if (req_align < 1ULL) req_align = 1ULL;
  bool uses_ptr_pc = kido_vk_uses_ptr_pc_subalign(
      is_binary, spv && spv->has_push_constants, has_immediate,
      desc_type, slot_idx, w->staging_align);
  VkBuffer desc_buf = vb->buffer;
  uint64_t desc_range = 0ULL;
  if (uses_ptr_pc) {
    desc_off = raw_off - (raw_off % w->staging_align);
    if (desc_off >= vb->aligned_len) return false;
    desc_range = vb->aligned_len - desc_off;
  } else if (req_align > 1ULL && (desc_off % req_align) != 0ULL) {
    kido_vk_align_result_t ar;
    if (!io_staging_cursor ||
        !kido_vk_align_cache_resolve(&slot->align_cache, vb->handle, vb->aligned_len,
                                     desc_off, req_align, w->staging_align,
                                     io_staging_cursor, w->slot_staging_bytes, &ar)) {
      return false;
    }
    if (ar.need_copy) {
      const uint8_t *cpu_src = buf_cpu_read_ptr(w, vb);
      if (!slot_ensure_staging(w, slot)) return false;
      /* Outside render passes (compute), copy GPU-written or device-local slices on the GPU
         instead of stalling the worker thread on in-flight fences. */
      if (bind_point == VK_PIPELINE_BIND_POINT_COMPUTE &&
          (vb->inflight_write_refs > 0u || vb->gpu_dirty ||
           (!cpu_src && vk_buf_needs_staging_host_access(vb) && !vb->needs_clear))) {
        if (!record_gpu_subalign_copy(w, slot, vb, ar.copy_src_off, ar.copy_dst_off,
                                      ar.copy_len)) {
          return false;
        }
      } else if (cpu_src) {
        if (vb->inflight_write_refs > 0u) {
          if (!drain_inflight_for_buf(w, (size_t)bidx)) return false;
          vb = &w->buffers[bidx];
          if (!vb->active) return false;
          cpu_src = buf_cpu_read_ptr(w, vb);
          if (!cpu_src) return false;
        }
        memcpy(slot->staging_ptr + ar.copy_dst_off, cpu_src + ar.copy_src_off,
               (size_t)ar.copy_len);
        w->stats.staging_copy_bytes += ar.copy_len;
      } else if (vk_buf_needs_staging_host_access(vb)) {
        if (vb->needs_clear) {
          memset(slot->staging_ptr + ar.copy_dst_off, 0, (size_t)ar.copy_len);
          w->stats.staging_copy_bytes += ar.copy_len;
        } else {
          if (vb->inflight_write_refs > 0u) {
            if (!drain_inflight_for_buf(w, (size_t)bidx)) return false;
            vb = &w->buffers[bidx];
            if (!vb->active) return false;
          }
          if (!vk_aux_readback_buffer_slice(w, vb->buffer, ar.copy_src_off,
                                            slot->staging_ptr + ar.copy_dst_off,
                                            ar.copy_len, NULL)) {
            return false;
          }
        }
      } else {
        return false;
      }
      /* Advance staging watermark for both CPU and GPU copies so cross-client scrub zeros it. */
      slot_note_staging_write(slot, *io_staging_cursor);
    }
    desc_buf = slot->staging_buf;
    desc_off = ar.stage_off;
    desc_range = ar.range;
  } else {
    if (desc_off >= vb->aligned_len) return false;
    desc_range = vb->aligned_len - desc_off;
  }
  if (desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER &&
      w->props.limits.maxUniformBufferRange > 0u &&
      desc_range > w->props.limits.maxUniformBufferRange) {
    desc_range = w->props.limits.maxUniformBufferRange;
  }
  *out_info = (VkDescriptorBufferInfo){desc_buf, desc_off, desc_range};
  return true;
}

bool bind_stage_descriptor_set_ex(worker_t *w,
                                  vk_cmd_slot_t *slot,
                                  VkPipelineBindPoint bind_point,
                                  VkPipelineLayout pipe_layout,
                                  VkDescriptorSetLayout ds_layout,
                                  bool use_push_desc,
                                  uint32_t target_set,
                                  const kido_spv_info_t *spv,
                                  uint32_t extra_ssbo_mask,
                                  bool is_binary,
                                  bool has_immediate,
                                  uint64_t *io_staging_cursor,
                                  const ptrdiff_t *buf_idx,
                                  const uint64_t *buf_off,
                                  const bool *is_bytes,
                                  const uint64_t *bytes_off,
                                  const uint32_t *bytes_len,
                                  const ptrdiff_t *tex_idx,
                                  const ptrdiff_t *samp_idx,
                                  const ptrdiff_t *accel_idx,
                                  const VkImageView *override_tex_views,
                                  const VkImageView *input_att_views,
                                  const VkImageLayout *input_att_layouts,
                                  uint32_t dirty_buf_mask,
                                  uint32_t dirty_tex_mask,
                                  uint32_t dirty_samp_mask,
                                  uint32_t dirty_accel_mask,
                                  vk_comp_hw_state_t *comp_hw,
                                  VkBuffer ro_const_buf,
                                  uint32_t bytes_ro_mask) {
  if (!stage_has_bindings(spv, target_set, extra_ssbo_mask)) return true;

  bool do_push = use_push_desc && w->has_push_descriptors && w->pfn_cmd_push_descriptor_set != NULL;
  bool hw_same_layout =
      (comp_hw != NULL && comp_hw->desc_valid && comp_hw->bound_desc_layout == pipe_layout);
  bool hw_any_changed = !hw_same_layout;
  if (comp_hw != NULL && !hw_same_layout) {
    comp_hw->pushed_buf_valid_mask = 0u;
    comp_hw->pushed_tex_valid_mask = 0u;
    comp_hw->pushed_samp_valid_mask = 0u;
    if (comp_hw->pc_valid && comp_hw->bound_pc_layout != pipe_layout) {
      comp_hw->pc_valid = false;
      comp_hw->bound_pc_layout = VK_NULL_HANDLE;
      comp_hw->bound_pc_size = 0u;
    }
  }
  if (!do_push) {
    /* Freshly allocated descriptor sets must populate every binding. */
    dirty_buf_mask = ~0u;
    dirty_tex_mask = ~0u;
    dirty_samp_mask = ~0u;
    dirty_accel_mask = ~0u;
  }

  VkDescriptorBufferInfo dbis[KMTL_VK_MAX_SPV_BINDINGS];
  VkDescriptorImageInfo diis[KMTL_VK_MAX_SPV_BINDINGS];
  VkWriteDescriptorSetAccelerationStructureKHR as_writes[KMTL_MAX_BUFFER_SLOTS];
  VkAccelerationStructureKHR as_handles[KMTL_MAX_BUFFER_SLOTS];
  VkWriteDescriptorSet writes[KMTL_VK_MAX_SPV_BINDINGS];
  uint32_t nw = 0;
  uint32_t nbi = 0;
  uint32_t nii = 0;
  uint32_t nas = 0;
  uint64_t written_mask = 0;

  /* First write explicit SSBO bindings from extra_ssbo_mask (used by compute pipelines). */
  for (uint32_t em = extra_ssbo_mask; em != 0u && nw < KMTL_VK_MAX_SPV_BINDINGS; em &= (em - 1u)) {
    uint32_t s = (uint32_t)__builtin_ctz(em);
    written_mask |= (1ULL << s);
    if (do_push && !(dirty_buf_mask & (1u << s)) &&
        (!comp_hw || ((comp_hw->pushed_buf_valid_mask & (1u << s)) != 0u &&
                      comp_hw->pushed_buf_type[s] == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER))) {
      continue;
    }
    VkDescriptorBufferInfo bi;
    if (is_bytes[s]) {
      VkBuffer bbuf = ((bytes_ro_mask & (1u << s)) != 0u && ro_const_buf != VK_NULL_HANDLE)
                          ? ro_const_buf
                          : slot->staging_buf;
      if (!bbuf) return false;
      bi = (VkDescriptorBufferInfo){bbuf, bytes_off[s], bytes_len[s]};
    } else {
      if (!resolve_buf_desc_info(w, slot, bind_point, spv, is_binary, has_immediate,
                                 VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, s, buf_idx[s], buf_off[s],
                                 io_staging_cursor, &bi)) {
        return false;
      }
    }
    if (comp_hw != NULL) {
      bool same_hw = hw_same_layout &&
                     (comp_hw->pushed_buf_valid_mask & (1u << s)) != 0u &&
                     comp_hw->pushed_buf_type[s] == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER &&
                     comp_hw->pushed_buf[s] == bi.buffer &&
                     comp_hw->pushed_buf_off[s] == bi.offset &&
                     comp_hw->pushed_buf_range[s] == bi.range;
      if (!same_hw) {
        hw_any_changed = true;
        comp_hw->pushed_buf[s] = bi.buffer;
        comp_hw->pushed_buf_off[s] = bi.offset;
        comp_hw->pushed_buf_range[s] = bi.range;
        comp_hw->pushed_buf_type[s] = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        comp_hw->pushed_buf_valid_mask |= (1u << s);
      } else if (do_push) {
        continue;
      }
    }
    dbis[nbi] = bi;
    writes[nw] = (VkWriteDescriptorSet){
        .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
        .dstSet = VK_NULL_HANDLE,
        .dstBinding = s,
        .descriptorCount = 1,
        .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
        .pBufferInfo = &dbis[nbi],
    };
    nbi++;
    nw++;
  }

  /* Write all reflected SPIR-V bindings for target_set (buffers, textures, samplers). */
  if (spv) {
    for (uint32_t i = 0; i < spv->num_bindings && nw < KMTL_VK_MAX_SPV_BINDINGS; i++) {
      const kido_spv_binding_t *bd = &spv->bindings[i];
      if (bd->set != target_set) continue;
      if (bd->binding < 64u && (written_mask & (1ULL << bd->binding))) continue;

      if (bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER ||
          bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER) {
        if (bd->binding >= KMTL_MAX_BUFFER_SLOTS) return false;
        uint32_t s = bd->binding;
        if (do_push && !(dirty_buf_mask & (1u << s)) &&
            (!comp_hw || ((comp_hw->pushed_buf_valid_mask & (1u << s)) != 0u &&
                          comp_hw->pushed_buf_type[s] == bd->desc_type))) {
          written_mask |= (1ULL << bd->binding);
          continue;
        }
        VkDescriptorBufferInfo bi;
        if (is_bytes[s]) {
          VkBuffer bbuf = ((bytes_ro_mask & (1u << s)) != 0u && ro_const_buf != VK_NULL_HANDLE)
                              ? ro_const_buf
                              : slot->staging_buf;
          if (!bbuf) return false;
          bi = (VkDescriptorBufferInfo){bbuf, bytes_off[s], bytes_len[s]};
        } else if (buf_idx[s] < 0) {
          if (!w->dummy_buf) return false;
          bi = (VkDescriptorBufferInfo){w->dummy_buf, 0u, 4096u};
        } else {
          if (!resolve_buf_desc_info(w, slot, bind_point, spv, is_binary, has_immediate,
                                     bd->desc_type, s, buf_idx[s], buf_off[s],
                                     io_staging_cursor, &bi)) {
            return false;
          }
        }
        if (comp_hw != NULL) {
          bool same_hw = hw_same_layout &&
                         (comp_hw->pushed_buf_valid_mask & (1u << s)) != 0u &&
                         comp_hw->pushed_buf_type[s] == bd->desc_type &&
                         comp_hw->pushed_buf[s] == bi.buffer &&
                         comp_hw->pushed_buf_off[s] == bi.offset &&
                         comp_hw->pushed_buf_range[s] == bi.range;
          if (!same_hw) {
            hw_any_changed = true;
            comp_hw->pushed_buf[s] = bi.buffer;
            comp_hw->pushed_buf_off[s] = bi.offset;
            comp_hw->pushed_buf_range[s] = bi.range;
            comp_hw->pushed_buf_type[s] = bd->desc_type;
            comp_hw->pushed_buf_valid_mask |= (1u << s);
          } else if (do_push) {
            written_mask |= (1ULL << bd->binding);
            continue;
          }
        }
        dbis[nbi] = bi;
        writes[nw] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
            .dstSet = VK_NULL_HANDLE,
            .dstBinding = bd->binding,
            .descriptorCount = 1,
            .descriptorType = bd->desc_type,
            .pBufferInfo = &dbis[nbi],
        };
        nbi++;
        nw++;
      } else if (bd->desc_type == VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE ||
                 bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE) {
        if (bd->binding < KMTL_VK_TEX_BINDING_BASE ||
            bd->binding >= KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {
          return false;
        }
        uint32_t tslot = bd->binding - KMTL_VK_TEX_BINDING_BASE;
        if (do_push && !(dirty_tex_mask & (1u << tslot)) &&
            (!comp_hw || ((comp_hw->pushed_tex_valid_mask & (1u << tslot)) != 0u &&
                          comp_hw->pushed_tex_type[tslot] == bd->desc_type))) {
          if (bd->binding < 64u) written_mask |= (1ULL << bd->binding);
          continue;
        }
        VkImageView iv = VK_NULL_HANDLE;
        VkImageLayout il = (bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE)
                               ? VK_IMAGE_LAYOUT_GENERAL
                               : VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
        if (bd->desc_type == VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE &&
            override_tex_views && override_tex_views[tslot] != VK_NULL_HANDLE) {
          iv = override_tex_views[tslot];
          il = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
        } else if (!tex_idx || tex_idx[tslot] < 0) {
          iv = (bd->image_dim == 2u && w->dummy_view_3d) ? w->dummy_view_3d : w->dummy_view_2d;
          if (iv == VK_NULL_HANDLE) return false;
          il = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
        } else {
          if ((size_t)tex_idx[tslot] >= w->textures_cap) return false;
          vk_texture_t *t = &w->textures[tex_idx[tslot]];
          if (!t->active) return false;
          if (bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE) {
            if (t->a8_over_r8_view) return false;
            iv = (t->storage_view != VK_NULL_HANDLE) ? t->storage_view : t->sample_view;
          } else {
            iv = t->sample_view;
          }
          if (iv == VK_NULL_HANDLE) return false;
        }
        if (comp_hw != NULL) {
          bool same_hw = hw_same_layout &&
                         (comp_hw->pushed_tex_valid_mask & (1u << tslot)) != 0u &&
                         comp_hw->pushed_tex_type[tslot] == bd->desc_type &&
                         comp_hw->pushed_tex_view[tslot] == iv &&
                         comp_hw->pushed_tex_layout[tslot] == il;
          if (!same_hw) {
            hw_any_changed = true;
            comp_hw->pushed_tex_view[tslot] = iv;
            comp_hw->pushed_tex_layout[tslot] = il;
            comp_hw->pushed_tex_type[tslot] = bd->desc_type;
            comp_hw->pushed_tex_valid_mask |= (1u << tslot);
          } else if (do_push) {
            if (bd->binding < 64u) written_mask |= (1ULL << bd->binding);
            continue;
          }
        }
        diis[nii] = (VkDescriptorImageInfo){
            .sampler = VK_NULL_HANDLE,
            .imageView = iv,
            .imageLayout = il,
        };
        writes[nw] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
            .dstSet = VK_NULL_HANDLE,
            .dstBinding = bd->binding,
            .descriptorCount = 1,
            .descriptorType = bd->desc_type,
            .pImageInfo = &diis[nii],
        };
        nii++;
        nw++;
      } else if (bd->desc_type == VK_DESCRIPTOR_TYPE_SAMPLER) {
        if (bd->binding < KMTL_VK_SAMP_BINDING_BASE ||
            bd->binding >= KMTL_VK_SAMP_BINDING_BASE + KMTL_VK_MAX_GFX_SAMPLERS) {
          return false;
        }
        uint32_t sslot = bd->binding - KMTL_VK_SAMP_BINDING_BASE;
        if (do_push && !(dirty_samp_mask & (1u << sslot)) &&
            (!comp_hw || (comp_hw->pushed_samp_valid_mask & (1u << sslot)) != 0u)) {
          if (bd->binding < 64u) written_mask |= (1ULL << bd->binding);
          continue;
        }
        VkSampler smp = VK_NULL_HANDLE;
        if (!samp_idx || samp_idx[sslot] < 0) {
          smp = w->dummy_sampler;
          if (smp == VK_NULL_HANDLE) return false;
        } else {
          if ((size_t)samp_idx[sslot] >= w->samplers_cap ||
              !w->samplers[samp_idx[sslot]].active) {
            return false;
          }
          smp = w->samplers[samp_idx[sslot]].sampler;
        }
        if (comp_hw != NULL) {
          bool same_hw = hw_same_layout &&
                         (comp_hw->pushed_samp_valid_mask & (1u << sslot)) != 0u &&
                         comp_hw->pushed_samp[sslot] == smp;
          if (!same_hw) {
            hw_any_changed = true;
            comp_hw->pushed_samp[sslot] = smp;
            comp_hw->pushed_samp_valid_mask |= (1u << sslot);
          } else if (do_push) {
            if (bd->binding < 64u) written_mask |= (1ULL << bd->binding);
            continue;
          }
        }
        diis[nii] = (VkDescriptorImageInfo){
            .sampler = smp,
            .imageView = VK_NULL_HANDLE,
            .imageLayout = VK_IMAGE_LAYOUT_UNDEFINED,
        };
        writes[nw] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
            .dstSet = VK_NULL_HANDLE,
            .dstBinding = bd->binding,
            .descriptorCount = 1,
            .descriptorType = VK_DESCRIPTOR_TYPE_SAMPLER,
            .pImageInfo = &diis[nii],
        };
        nii++;
        nw++;
      } else if (bd->desc_type == VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER) {
        if (bd->binding < KMTL_VK_TEX_BINDING_BASE ||
            bd->binding >= KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {
          return false;
        }
        uint32_t tslot = bd->binding - KMTL_VK_TEX_BINDING_BASE;
        if (tslot >= KMTL_VK_MAX_GFX_SAMPLERS) return false;
        if (do_push && !((dirty_tex_mask | dirty_samp_mask) & (1u << tslot))) {
          if (bd->binding < 64u) written_mask |= (1ULL << bd->binding);
          continue;
        }
        VkImageView iv = VK_NULL_HANDLE;
        VkImageLayout il = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
        if (override_tex_views && override_tex_views[tslot] != VK_NULL_HANDLE) {
          iv = override_tex_views[tslot];
        } else if (!tex_idx || tex_idx[tslot] < 0) {
          iv = (bd->image_dim == 2u && w->dummy_view_3d) ? w->dummy_view_3d : w->dummy_view_2d;
        } else if ((size_t)tex_idx[tslot] < w->textures_cap &&
                   w->textures[tex_idx[tslot]].active) {
          iv = w->textures[tex_idx[tslot]].sample_view;
        }
        VkSampler smp = VK_NULL_HANDLE;
        if (!samp_idx || samp_idx[tslot] < 0) {
          smp = w->dummy_sampler;
        } else if ((size_t)samp_idx[tslot] < w->samplers_cap &&
                   w->samplers[samp_idx[tslot]].active) {
          smp = w->samplers[samp_idx[tslot]].sampler;
        }
        if (iv == VK_NULL_HANDLE || smp == VK_NULL_HANDLE) return false;
        if (comp_hw != NULL) {
          hw_any_changed = true;
          comp_hw->pushed_tex_valid_mask &= ~(1u << tslot);
        }
        diis[nii] = (VkDescriptorImageInfo){
            .sampler = smp,
            .imageView = iv,
            .imageLayout = il,
        };
        writes[nw] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
            .dstSet = VK_NULL_HANDLE,
            .dstBinding = bd->binding,
            .descriptorCount = 1,
            .descriptorType = VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER,
            .pImageInfo = &diis[nii],
        };
        nii++;
        nw++;
      } else if (bd->desc_type == VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT) {
        uint32_t aidx = bd->input_att_index;
        if (target_set != 1u || aidx >= KMTL_MAX_COLOR_ATTACHMENTS ||
            !input_att_views || !input_att_layouts || input_att_views[aidx] == VK_NULL_HANDLE) {
          return false;
        }
        diis[nii] = (VkDescriptorImageInfo){
            .sampler = VK_NULL_HANDLE,
            .imageView = input_att_views[aidx],
            .imageLayout = input_att_layouts[aidx],
        };
        writes[nw] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
            .dstSet = VK_NULL_HANDLE,
            .dstBinding = bd->binding,
            .descriptorCount = 1u,
            .descriptorType = VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT,
            .pImageInfo = &diis[nii],
        };
        nii++;
        nw++;
      } else if (bd->desc_type == VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR) {
        if (!w->has_raytracing || !accel_idx || bd->binding >= KMTL_MAX_BUFFER_SLOTS ||
            nas >= KMTL_MAX_BUFFER_SLOTS) {
          return false;
        }
        if (do_push && !(dirty_accel_mask & (1u << bd->binding))) {
          written_mask |= (1ULL << bd->binding);
          continue;
        }
        ptrdiff_t aidx = accel_idx[bd->binding];
        if (aidx < 0 || (size_t)aidx >= w->accel_structs_cap) return false;
        vk_accel_struct_t *as = &w->accel_structs[aidx];
        if (!as->active || !as->built) return false;
        VkAccelerationStructureKHR vk_as = VK_NULL_HANDLE;
        if (as->kind == KMTL_AS_KIND_TOP) {
          vk_as = as->vk_as;
        } else if (as->kind == KMTL_AS_KIND_BOTTOM) {
          if (as->wrapped_dirty) {
            if (as->wrapped_inst_buf != VK_NULL_HANDLE || as->wrapped_inst_mem != VK_NULL_HANDLE) {
              if (!slot_push_deferred_buf(slot, as->wrapped_inst_buf, as->wrapped_inst_mem)) {
                return false;
              }
              as->wrapped_inst_buf = VK_NULL_HANDLE;
              as->wrapped_inst_mem = VK_NULL_HANDLE;
            }
            if (as->inflight_refs > 0u &&
                (as->wrapped_scratch_buf != VK_NULL_HANDLE ||
                 as->wrapped_scratch_mem != VK_NULL_HANDLE)) {
              if (!slot_push_deferred_buf(slot, as->wrapped_scratch_buf, as->wrapped_scratch_mem)) {
                return false;
              }
              as->wrapped_scratch_buf = VK_NULL_HANDLE;
              as->wrapped_scratch_mem = VK_NULL_HANDLE;
              as->wrapped_scratch_cap = 0u;
            }
          }
          if (!vk_rt_ensure_wrapped_tlas(w->device, &w->mem_props, &w->rt_fn, &w->rt_limits,
                                         slot->cmd_buf, w->has_sync2,
                                         w->pfn_cmd_pipeline_barrier2, as, &vk_as)) {
            return false;
          }
        }
        if (vk_as == VK_NULL_HANDLE) return false;
        if (comp_hw != NULL) hw_any_changed = true;
        as_handles[nas] = vk_as;
        as_writes[nas] = (VkWriteDescriptorSetAccelerationStructureKHR){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET_ACCELERATION_STRUCTURE_KHR,
            .accelerationStructureCount = 1u,
            .pAccelerationStructures = &as_handles[nas],
        };
        writes[nw] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
            .pNext = &as_writes[nas],
            .dstSet = VK_NULL_HANDLE,
            .dstBinding = bd->binding,
            .descriptorCount = 1u,
            .descriptorType = VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR,
        };
        nas++;
        nw++;
      }
      if (bd->binding < 64u) written_mask |= (1ULL << bd->binding);
    }
  }

  if (do_push) {
    if (nw > 0u) {
      w->pfn_cmd_push_descriptor_set(slot->cmd_buf, bind_point, pipe_layout, target_set, nw, writes);
      if (bind_point == VK_PIPELINE_BIND_POINT_COMPUTE) {
        w->stats.compute_push_desc_hits++;
      }
    } else if (comp_hw != NULL && hw_same_layout && bind_point == VK_PIPELINE_BIND_POINT_COMPUTE) {
      w->stats.compute_desc_cache_skips++;
    }
  } else if (nw > 0u) {
    if (comp_hw != NULL && hw_same_layout && !hw_any_changed) {
      if (bind_point == VK_PIPELINE_BIND_POINT_COMPUTE) {
        w->stats.compute_desc_cache_skips++;
      }
    } else {
      VkDescriptorSet dset = VK_NULL_HANDLE;
      if (!slot_alloc_desc_set(w, slot, ds_layout, &dset)) return false;
      for (uint32_t wi = 0u; wi < nw; wi++) writes[wi].dstSet = dset;
      vkUpdateDescriptorSets(w->device, nw, writes, 0u, NULL);
      vkCmdBindDescriptorSets(slot->cmd_buf, bind_point, pipe_layout, target_set, 1u, &dset, 0u, NULL);
    }
  }
  if (comp_hw != NULL) {
    comp_hw->desc_valid = true;
    comp_hw->bound_desc_layout = pipe_layout;
  }
  return true;
}

bool bind_stage_descriptor_set(worker_t *w,
                               vk_cmd_slot_t *slot,
                               VkPipelineBindPoint bind_point,
                               VkPipelineLayout pipe_layout,
                               VkDescriptorSetLayout ds_layout,
                               bool use_push_desc,
                               uint32_t target_set,
                               const kido_spv_info_t *spv,
                               uint32_t extra_ssbo_mask,
                               bool is_binary,
                               bool has_immediate,
                               uint64_t *io_staging_cursor,
                               const ptrdiff_t *buf_idx,
                               const uint64_t *buf_off,
                               const bool *is_bytes,
                               const uint64_t *bytes_off,
                               const uint32_t *bytes_len,
                               const ptrdiff_t *tex_idx,
                               const ptrdiff_t *samp_idx,
                               const ptrdiff_t *accel_idx,
                               const VkImageView *override_tex_views,
                               const VkImageView *input_att_views,
                               const VkImageLayout *input_att_layouts) {
  return bind_stage_descriptor_set_ex(w, slot, bind_point, pipe_layout, ds_layout, use_push_desc,
                                      target_set, spv, extra_ssbo_mask, is_binary, has_immediate,
                                      io_staging_cursor, buf_idx, buf_off, is_bytes, bytes_off,
                                      bytes_len, tex_idx, samp_idx, accel_idx, override_tex_views,
                                      input_att_views, input_att_layouts, ~0u, ~0u, ~0u, ~0u,
                                      NULL, VK_NULL_HANDLE, 0u);
}

bool extract_draw_header_spec_vals(worker_t *w,
                                   const vk_render_pipeline_t *rp,
                                   const vk_cmd_slot_t *slot,
                                   const ptrdiff_t *buf_idx,
                                   const uint64_t *buf_off,
                                   const bool *is_bytes,
                                   const uint8_t *const *bytes_src,
                                   const uint32_t *bytes_len,
                                   uint32_t out_vals[KIDO_VK_SPEC_MAX_WORDS]) {
  if (!w || !rp || !rp->has_header_spec || rp->header_spec.num_entries == 0u || !out_vals) {
    return false;
  }
  const kido_vk_header_spec_plan_t *plan = &rp->header_spec;
  const uint8_t *src_ptrs[KMTL_MAX_BUFFER_SLOTS];
  uint8_t *owned_bufs[KMTL_MAX_BUFFER_SLOTS];
  memset(src_ptrs, 0, sizeof(src_ptrs));
  memset(owned_bufs, 0, sizeof(owned_bufs));
  bool saw_bytes = false;
  bool saw_buffer = false;
  bool ok = true;

  for (uint32_t b = 0u; b < KMTL_MAX_BUFFER_SLOTS; b++) {
    if (!(plan->binding_mask & (1u << b))) continue;
    uint32_t need_bytes = plan->min_bytes_by_binding[b];
    if (is_bytes[b]) {
      if (!bytes_src[b] || bytes_len[b] < need_bytes) { ok = false; break; }
      src_ptrs[b] = bytes_src[b];
      saw_bytes = true;
    } else if (buf_idx[b] >= 0 && (size_t)buf_idx[b] < w->buffers_cap) {
      const vk_buffer_t *vb = &w->buffers[buf_idx[b]];
      if (!vb->active || vb->inflight_write_refs > 0u || vb->deferred_write_refs > 0u ||
          vb->gpu_dirty) {
        ok = false;
        break;
      }
      /* Ensure this buffer is not written anywhere in the current command buffer. */
      if (slot) {
        for (size_t ti = 0; ti < slot->n_touched; ti++) {
          if (slot->touched_idx[ti] == (size_t)buf_idx[b] && slot->touched_written[ti]) {
            ok = false;
            break;
          }
        }
        if (!ok) break;
      }
      if (buf_off[b] > vb->aligned_len || vb->aligned_len - buf_off[b] < need_bytes) {
        ok = false;
        break;
      }
      const uint8_t *cpu_ptr = buf_cpu_read_ptr(w, vb);
      if (cpu_ptr) {
        src_ptrs[b] = cpu_ptr + buf_off[b];
      } else if (vk_buf_is_guest_dmabuf(vb) && need_bytes > 0u && need_bytes <= 65536u &&
                 w->xfer_staging_ptr && w->slot_staging_bytes > 0ULL) {
        uint8_t *tmp = (uint8_t *)malloc(need_bytes);
        if (!tmp || !vk_aux_readback_buffer_slice(w, vb->buffer, buf_off[b], tmp, need_bytes, NULL)) {
          free(tmp);
          ok = false;
          break;
        }
        owned_bufs[b] = tmp;
        src_ptrs[b] = tmp;
      } else {
        ok = false;
        break;
      }
      saw_buffer = true;
    } else {
      ok = false;
      break;
    }
  }

  if (ok) {
    if (!w->logged_header_spec_bind_kind) {
      w->logged_header_spec_bind_kind = true;
      fprintf(stderr, "kido-vk-worker: header specialization source binding kind: setBytes=%d sharedBuffer=%d\n",
              saw_bytes ? 1 : 0, saw_buffer ? 1 : 0);
    }

    memset(out_vals, 0, KIDO_VK_SPEC_MAX_WORDS * sizeof(uint32_t));
    for (uint32_t e = 0u; e < plan->num_entries; e++) {
      uint8_t b = plan->entries[e].binding;
      uint16_t wi = plan->entries[e].word_idx;
      memcpy(&out_vals[e], src_ptrs[b] + (size_t)wi * 4u, 4u);
    }
  }
  for (uint32_t b = 0u; b < KMTL_MAX_BUFFER_SLOTS; b++) {
    free(owned_bufs[b]);
  }
  return ok;
}

static bool ensure_render_set_bytes_staged(worker_t *w,
                                           vk_cmd_slot_t *slot,
                                           vk_render_enc_state_t *rs,
                                           const vk_render_pipeline_t *rpso,
                                           vk_sb_cache_t *sb_cache,
                                           uint32_t client_id,
                                           VkBuffer *io_ro_const_buf,
                                           uint64_t *io_staging_cursor,
                                           uint32_t *io_dirty,
                                           const char **out_err) {
  uint32_t need_mask[2] = {0u, 0u};
  uint32_t wr_mask[2] = {0u, 0u};
  for (uint32_t i = 0u; i < rpso->num_vtx_layouts; i++) {
    uint32_t bslot = rpso->vtx_layouts[i].layout_index;
    if (bslot < KMTL_MAX_BUFFER_SLOTS) need_mask[0] |= (1u << bslot);
  }
  for (uint32_t st = 0u; st < 2u; st++) {
    if (st == 1u && !rpso->has_frag) continue;
    const kido_spv_info_t *spv = (st == 0u) ? &rpso->vtx_spv : &rpso->frag_spv;
    for (uint32_t bi = 0u; bi < spv->num_bindings; bi++) {
      const kido_spv_binding_t *bd = &spv->bindings[bi];
      if (bd->set != st || bd->binding >= KMTL_MAX_BUFFER_SLOTS) continue;
      if (bd->desc_type != VK_DESCRIPTOR_TYPE_STORAGE_BUFFER &&
          bd->desc_type != VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER) {
        continue;
      }
      if (st == 0u && rpso->vtx_immediate_size > 0u && bd->binding == rpso->vtx_immediate_slot) {
        continue;
      }
      need_mask[st] |= (1u << bd->binding);
      if (bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER && !bd->readonly) {
        wr_mask[st] |= (1u << bd->binding);
        if (rs->is_bytes[st][bd->binding]) {
          rs->bytes_written_mask[st] |= (1u << bd->binding);
        }
      }
    }
    uint32_t promote = wr_mask[st] & rs->bytes_cached_mask[st];
    if (promote != 0u) {
      rs->bytes_unstaged_mask[st] |= promote;
      rs->bytes_cached_mask[st] &= ~promote;
      rs->bytes_ro_mask[st] &= ~promote;
    }
  }

  if ((need_mask[0] & rs->bytes_unstaged_mask[0]) == 0u &&
      (need_mask[1] & rs->bytes_unstaged_mask[1]) == 0u) {
    return true;
  }

  uint64_t g_bytes_align = w->staging_align;
  if (w->props.limits.minUniformBufferOffsetAlignment > g_bytes_align) {
    g_bytes_align = w->props.limits.minUniformBufferOffsetAlignment;
  }
  if (g_bytes_align < 16u) g_bytes_align = 16u;

  for (uint32_t st = 0u; st < 2u; st++) {
    uint32_t pending = need_mask[st] & rs->bytes_unstaged_mask[st];
    while (pending) {
      uint32_t s = (uint32_t)__builtin_ctz(pending);
      pending &= (pending - 1u);
      if (!rs->is_bytes[st][s] || !rs->bytes_src[st][s]) continue;
      uint32_t sbit = 1u << s;
      bool is_wr = (wr_mask[st] & sbit) != 0u;
      uint32_t len = rs->bytes_len[st][s];
      uint64_t sb_hash = 0ULL;
      uint64_t cached_off = 0ULL;
      if (!is_wr && io_ro_const_buf != NULL && len > 0u && len <= KMTL_RO_CONST_MAX_ITEM &&
          client_ro_const_stage(w, slot, client_id, rs->bytes_src[st][s], len, g_bytes_align,
                                io_ro_const_buf, &cached_off)) {
        rs->bytes_off[st][s] = cached_off;
        rs->bytes_unstaged_mask[st] &= ~sbit;
        rs->bytes_cached_mask[st] |= sbit;
        rs->bytes_ro_mask[st] |= sbit;
        rs->dirty_buf_mask[st] |= sbit;
        *io_dirty |= (st == 0u) ? (KMTL_DIRTY_VTX_BUFS | KMTL_DIRTY_VTX_DESC)
                                : KMTL_DIRTY_FRAG_DESC;
        continue;
      }
      if (!is_wr && sb_cache != NULL && len > 0u && len <= KMTL_SB_CACHE_MAX_BYTES &&
          slot->staging_ptr != NULL &&
          sb_cache_lookup(sb_cache, slot->staging_ptr, *io_staging_cursor,
                          rs->bytes_src[st][s], len, g_bytes_align, &sb_hash, &cached_off)) {
        rs->bytes_off[st][s] = cached_off;
        rs->bytes_unstaged_mask[st] &= ~sbit;
        rs->bytes_cached_mask[st] |= sbit;
        rs->bytes_ro_mask[st] &= ~sbit;
        rs->dirty_buf_mask[st] |= sbit;
        *io_dirty |= (st == 0u) ? (KMTL_DIRTY_VTX_BUFS | KMTL_DIRTY_VTX_DESC)
                                : KMTL_DIRTY_FRAG_DESC;
        continue;
      }
      if (!slot_ensure_staging(w, slot)) {
        *out_err = "failed to allocate slot staging buffer";
        return false;
      }
      uint64_t off = align_up(*io_staging_cursor, g_bytes_align);
      if (off < *io_staging_cursor || off > w->slot_staging_bytes ||
          len > w->slot_staging_bytes - off) {
        *out_err = "staging buffer exhausted inside render pass";
        return false;
      }
      if (len > 0u) {
        memcpy(slot->staging_ptr + off, rs->bytes_src[st][s], len);
        w->stats.staging_copy_bytes += (uint64_t)len;
        if (!is_wr && sb_cache != NULL && len <= KMTL_SB_CACHE_MAX_BYTES) {
          if (sb_hash == 0ULL) sb_hash = sb_cache_hash(rs->bytes_src[st][s], len);
          sb_cache_insert(sb_cache, sb_hash, len, off);
          rs->bytes_cached_mask[st] |= sbit;
        } else {
          rs->bytes_cached_mask[st] &= ~sbit;
        }
      } else {
        rs->bytes_cached_mask[st] &= ~sbit;
      }
      rs->bytes_ro_mask[st] &= ~sbit;
      *io_staging_cursor = off + len;
      slot_note_staging_write(slot, *io_staging_cursor);
      rs->bytes_off[st][s] = off;
      rs->bytes_unstaged_mask[st] &= ~sbit;
      rs->dirty_buf_mask[st] |= sbit;
      *io_dirty |= (st == 0u) ? (KMTL_DIRTY_VTX_BUFS | KMTL_DIRTY_VTX_DESC)
                              : KMTL_DIRTY_FRAG_DESC;
    }
  }
  return true;
}

bool prepare_draw_call(worker_t *w,
                       vk_cmd_slot_t *slot,
                       vk_render_enc_state_t *rs,
                       vk_sb_cache_t *sb_cache,
                       uint32_t client_id,
                       VkBuffer *io_ro_const_buf,
                       uint64_t *io_staging_cursor,
                       uint32_t primitive_type,
                       const char **out_err) {
  VkCommandBuffer cmd_buf = slot->cmd_buf;
  vk_render_pipeline_t *rpso = &w->render_pipelines[rs->cur_rpso_idx];
  VkPrimitiveTopology vk_topo = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;
  if (!kido_vk_map_primitive_type(primitive_type, &vk_topo)) {
    *out_err = "invalid primitive type";
    return false;
  }
  uint32_t topo_class = kido_vk_topology_class(vk_topo);
  uint32_t dirty = rs->dirty_mask;

  bool rpso_needs_sfmt = rpso->vtx_needs_storage_fmt_spec || rpso->frag_needs_storage_fmt_spec;
  bool rebind_for_spec = rpso->has_header_spec && ((dirty & KMTL_DIRTY_FRAG_DESC) != 0u);
  bool rebind_for_sfmt = (rpso->vtx_needs_storage_fmt_spec && ((dirty & KMTL_DIRTY_VTX_DESC) != 0u)) ||
                         (rpso->frag_needs_storage_fmt_spec && ((dirty & KMTL_DIRTY_FRAG_DESC) != 0u));
  if ((dirty & KMTL_DIRTY_PIPELINE) || topo_class != rs->bound_topo_class ||
      rs->bound_pipe == VK_NULL_HANDLE || rebind_for_spec || rebind_for_sfmt) {
    VkPipeline pipe = VK_NULL_HANDLE;
    uint32_t spec_vals[KIDO_VK_SPEC_MAX_WORDS];
    if (rpso_needs_sfmt) {
      pipe = get_or_create_render_storage_fmt_variant(
          w, slot, rpso, topo_class, rs->fill_mode, rs->depth_clip_mode, rs->using_legacy_rp,
          rs->tex_idx[0], rs->tex_idx[1]);
    } else {
      if (rpso->has_header_spec &&
          extract_draw_header_spec_vals(w, rpso, slot, rs->buf_idx[1], rs->buf_off[1],
                                        rs->is_bytes[1], rs->bytes_src[1], rs->bytes_len[1],
                                        spec_vals)) {
        pipe = get_or_create_render_spec_variant(w, slot, rpso, topo_class, rs->fill_mode,
                                                 rs->depth_clip_mode, rs->using_legacy_rp, spec_vals);
      }
      if (pipe == VK_NULL_HANDLE) {
        pipe = get_or_create_render_variant(
            w, rpso, topo_class, rs->fill_mode, rs->depth_clip_mode, rs->using_legacy_rp);
      }
    }
    if (pipe == VK_NULL_HANDLE) {
      *out_err = "vkCreateGraphicsPipelines failed";
      return false;
    }
    if (pipe != rs->bound_pipe) {
      vkCmdBindPipeline(cmd_buf, VK_PIPELINE_BIND_POINT_GRAPHICS, pipe);
      rs->bound_pipe = pipe;
    }
    if (rpso->pipe_layout != rs->bound_pipe_layout) {
      dirty |= KMTL_DIRTY_VTX_DESC | KMTL_DIRTY_FRAG_DESC | KMTL_DIRTY_PUSH_CONST;
      rs->bound_pipe_layout = rpso->pipe_layout;
      rs->bound_ds_layout[0] = VK_NULL_HANDLE;
      rs->bound_ds_layout[1] = VK_NULL_HANDLE;
      rs->dirty_buf_mask[0] = ~0u;
      rs->dirty_buf_mask[1] = ~0u;
      rs->dirty_tex_mask[0] = ~0u;
      rs->dirty_tex_mask[1] = ~0u;
      rs->dirty_samp_mask[0] = ~0u;
      rs->dirty_samp_mask[1] = ~0u;
    }
    rs->bound_topo_class = topo_class;
  }

  /* Match viewport & scissor counts (required by VK_DYNAMIC_STATE_{VIEWPORT,SCISSOR}_WITH_COUNT). */
  if (dirty & (KMTL_DIRTY_VIEWPORT | KMTL_DIRTY_SCISSOR)) {
    uint32_t n_vp = rs->num_viewports ? rs->num_viewports : 1u;
    uint32_t n_sc = rs->num_scissors ? rs->num_scissors : 1u;
    uint32_t cnt = (n_vp > n_sc) ? n_vp : n_sc;
    if (!w->has_multi_viewport) cnt = 1u;
    if (cnt > KMTL_MAX_VIEWPORTS) cnt = KMTL_MAX_VIEWPORTS;
    bool cnt_changed = (cnt != rs->bound_vp_sc_cnt);
    if ((dirty & KMTL_DIRTY_VIEWPORT) || cnt_changed) {
      VkViewport vk_vps[KMTL_MAX_VIEWPORTS];
      float max_vp_w = (w->props.limits.maxViewportDimensions[0] > 0u)
                           ? (float)w->props.limits.maxViewportDimensions[0]
                           : 16384.0f;
      float max_vp_h = (w->props.limits.maxViewportDimensions[1] > 0u)
                           ? (float)w->props.limits.maxViewportDimensions[1]
                           : 16384.0f;
      double vp_min = (double)w->props.limits.viewportBoundsRange[0];
      double vp_max = (double)w->props.limits.viewportBoundsRange[1];
      if (!isfinite(vp_min) || !isfinite(vp_max) || !(vp_min < vp_max)) {
        vp_min = -32768.0;
        vp_max = 32767.0;
      }
      if (vp_min < -(double)FLT_MAX) vp_min = -(double)FLT_MAX;
      if (vp_max > (double)FLT_MAX) vp_max = (double)FLT_MAX;
      for (uint32_t i = 0; i < cnt; i++) {
        const struct kmtl_viewport_data *v = &rs->viewports[(i < n_vp) ? i : (n_vp - 1u)];
        double ox = isfinite(v->origin_x) ? v->origin_x : 0.0;
        double oy = isfinite(v->origin_y) ? v->origin_y : 0.0;
        double vw = (isfinite(v->width) && v->width >= 0.0) ? v->width : 0.0;
        double vh = (isfinite(v->height) && v->height >= 0.0) ? v->height : 0.0;
        if (ox < vp_min) ox = vp_min;
        if (ox > vp_max) ox = vp_max;
        if (oy < vp_min) oy = vp_min;
        if (oy > vp_max) oy = vp_max;
        if (vw > (double)max_vp_w) vw = (double)max_vp_w;
        if (vh > (double)max_vp_h) vh = (double)max_vp_h;
        if (vw > vp_max - ox) vw = vp_max - ox;
        if (vw < 0.0) vw = 0.0;
        double vy_d = oy + vh;
        if (!isfinite(vy_d) || vy_d > vp_max) vy_d = vp_max;
        if (vy_d < vp_min) vy_d = vp_min;
        if (vh > vy_d - vp_min) vh = vy_d - vp_min;
        if (vh < 0.0) vh = 0.0;
        double zn_d = isfinite(v->znear) ? v->znear : 0.0;
        double zf_d = isfinite(v->zfar) ? v->zfar : 1.0;
        if (zn_d < 0.0) zn_d = 0.0;
        if (zn_d > 1.0) zn_d = 1.0;
        if (zf_d < 0.0) zf_d = 0.0;
        if (zf_d > 1.0) zf_d = 1.0;
        /* Negative viewport height (Vulkan 1.1+ maintenance1) preserves Metal Y-up NDC natively. */
        vk_vps[i] = (VkViewport){
            .x = (float)ox,
            .y = (float)vy_d,
            .width = (float)vw,
            .height = (float)(-vh),
            .minDepth = (float)zn_d,
            .maxDepth = (float)zf_d,
        };
      }
      w->pfn_cmd_set_viewport_with_count(cmd_buf, cnt, vk_vps);
    }
    if ((dirty & KMTL_DIRTY_SCISSOR) || cnt_changed) {
      VkRect2D vk_scs[KMTL_MAX_SCISSORS];
      for (uint32_t i = 0; i < cnt; i++) {
        const struct kmtl_scissor_data *s = &rs->scissors[(i < n_sc) ? i : (n_sc - 1u)];
        uint64_t sx = s->x > (uint64_t)INT32_MAX ? (uint64_t)INT32_MAX : s->x;
        uint64_t sy = s->y > (uint64_t)INT32_MAX ? (uint64_t)INT32_MAX : s->y;
        uint64_t max_sw = (uint64_t)INT32_MAX - sx;
        uint64_t max_sh = (uint64_t)INT32_MAX - sy;
        uint64_t sw = s->width > max_sw ? max_sw : s->width;
        uint64_t sh = s->height > max_sh ? max_sh : s->height;
        vk_scs[i] = (VkRect2D){
            .offset = {(int32_t)sx, (int32_t)sy},
            .extent = {(uint32_t)sw, (uint32_t)sh},
        };
      }
      w->pfn_cmd_set_scissor_with_count(cmd_buf, cnt, vk_scs);
    }
    rs->bound_vp_sc_cnt = cnt;
  }

  if (dirty & KMTL_DIRTY_CULL) {
    VkCullModeFlags vk_cull = (rs->cull_mode == 1u)   ? VK_CULL_MODE_FRONT_BIT
                              : (rs->cull_mode == 2u) ? VK_CULL_MODE_BACK_BIT
                                                      : VK_CULL_MODE_NONE;
    w->pfn_cmd_set_cull_mode(cmd_buf, vk_cull);
  }
  if (dirty & KMTL_DIRTY_FRONT_FACE) {
    /* With negative viewport height, framebuffer winding matches Metal directly (Vulkan Spec 27.6). */
    VkFrontFace vk_front = (rs->front_winding == 1u) ? VK_FRONT_FACE_COUNTER_CLOCKWISE
                                                     : VK_FRONT_FACE_CLOCKWISE;
    w->pfn_cmd_set_front_face(cmd_buf, vk_front);
  }
  if (vk_topo != rs->bound_topo) {
    w->pfn_cmd_set_primitive_topology(cmd_buf, vk_topo);
    rs->bound_topo = vk_topo;
  }
  if (w->pfn_cmd_set_primitive_restart_enable) {
    int32_t want_restart = kido_vk_topology_uses_prim_restart(vk_topo) ? 1 : 0;
    if (want_restart != rs->bound_prim_restart) {
      w->pfn_cmd_set_primitive_restart_enable(cmd_buf, want_restart ? VK_TRUE : VK_FALSE);
      rs->bound_prim_restart = want_restart;
    }
  }

  if (dirty & KMTL_DIRTY_DEPTH_STENCIL) {
    bool eff_depth_test = rs->has_depth && rs->ds.depth_test;
    bool eff_depth_write = rs->has_depth && rs->ds.depth_write;
    bool eff_stencil_test = rs->has_stencil && rs->ds.stencil_test;
    w->pfn_cmd_set_depth_test_enable(cmd_buf, eff_depth_test ? VK_TRUE : VK_FALSE);
    w->pfn_cmd_set_depth_write_enable(cmd_buf, eff_depth_write ? VK_TRUE : VK_FALSE);
    w->pfn_cmd_set_depth_compare_op(cmd_buf, rs->ds.depth_compare);

    w->pfn_cmd_set_stencil_test_enable(cmd_buf, eff_stencil_test ? VK_TRUE : VK_FALSE);
    w->pfn_cmd_set_stencil_op(cmd_buf, VK_STENCIL_FACE_FRONT_BIT, rs->ds.front.failOp, rs->ds.front.passOp,
                              rs->ds.front.depthFailOp, rs->ds.front.compareOp);
    w->pfn_cmd_set_stencil_op(cmd_buf, VK_STENCIL_FACE_BACK_BIT, rs->ds.back.failOp, rs->ds.back.passOp,
                              rs->ds.back.depthFailOp, rs->ds.back.compareOp);
    vkCmdSetStencilCompareMask(cmd_buf, VK_STENCIL_FACE_FRONT_BIT, rs->ds.front.compareMask);
    vkCmdSetStencilCompareMask(cmd_buf, VK_STENCIL_FACE_BACK_BIT, rs->ds.back.compareMask);
    vkCmdSetStencilWriteMask(cmd_buf, VK_STENCIL_FACE_FRONT_BIT, rs->ds.front.writeMask);
    vkCmdSetStencilWriteMask(cmd_buf, VK_STENCIL_FACE_BACK_BIT, rs->ds.back.writeMask);
  }
  if (dirty & KMTL_DIRTY_STENCIL_REF) {
    vkCmdSetStencilReference(cmd_buf, VK_STENCIL_FACE_FRONT_BIT, rs->stencil_ref_front);
    vkCmdSetStencilReference(cmd_buf, VK_STENCIL_FACE_BACK_BIT, rs->stencil_ref_back);
  }

  if (dirty & KMTL_DIRTY_DEPTH_BIAS) {
    float db_const = isfinite(rs->depth_bias) ? rs->depth_bias : 0.0f;
    float db_slope = isfinite(rs->depth_bias_slope) ? rs->depth_bias_slope : 0.0f;
    float db_clamp = (w->has_depth_bias_clamp && isfinite(rs->depth_bias_clamp)) ? rs->depth_bias_clamp : 0.0f;
    bool bias_en = (db_const != 0.0f || db_slope != 0.0f);
    w->pfn_cmd_set_depth_bias_enable(cmd_buf, bias_en ? VK_TRUE : VK_FALSE);
    vkCmdSetDepthBias(cmd_buf, db_const, db_clamp, db_slope);
  }
  if (dirty & KMTL_DIRTY_BLEND_COLOR) {
    vkCmdSetBlendConstants(cmd_buf, rs->blend_color);
  }

  /* Lazily stage only setBytes slots actually referenced by this pipeline's VBOs or descriptors. */
  if (!ensure_render_set_bytes_staged(w, slot, rs, rpso, sb_cache, client_id, io_ro_const_buf,
                                      io_staging_cursor, &dirty, out_err)) {
    return false;
  }
  VkBuffer ro_const_buf = io_ro_const_buf ? *io_ro_const_buf : VK_NULL_HANDLE;

  /* Bind vertex input buffers declared in MTLVertexDescriptor layouts when dirty. */
  if (dirty & KMTL_DIRTY_VTX_BUFS) {
    if (rpso->num_vtx_layouts > KMTL_MAX_VERTEX_LAYOUTS) {
      *out_err = "vertex layout count exceeds limit";
      return false;
    }
    for (uint32_t i = 0; i < rpso->num_vtx_layouts; i++) {
      uint32_t bslot = rpso->vtx_layouts[i].layout_index;
      if (bslot >= KMTL_MAX_BUFFER_SLOTS) {
        *out_err = "vertex layout index out of range";
        return false;
      }
      VkBuffer vb = VK_NULL_HANDLE;
      VkDeviceSize voff = 0;
      VkDeviceSize vsize = 0;
      if (rs->is_bytes[0][bslot]) {
        bool use_ro = ((rs->bytes_ro_mask[0] & (1u << bslot)) != 0u &&
                       ro_const_buf != VK_NULL_HANDLE);
        VkBuffer bbuf = use_ro ? ro_const_buf : slot->staging_buf;
        uint64_t blim = use_ro ? (uint64_t)KMTL_RO_CONST_BYTES : w->slot_staging_bytes;
        if (!bbuf || rs->bytes_off[0][bslot] >= blim ||
            rs->bytes_len[0][bslot] > blim - rs->bytes_off[0][bslot]) {
          *out_err = "invalid staging buffer range for vertex bytes";
          return false;
        }
        vb = bbuf;
        voff = rs->bytes_off[0][bslot];
        vsize = rs->bytes_len[0][bslot];
      } else if (rs->buf_idx[0][bslot] >= 0 && (size_t)rs->buf_idx[0][bslot] < w->buffers_cap &&
                 w->buffers[rs->buf_idx[0][bslot]].active) {
        const vk_buffer_t *b = &w->buffers[rs->buf_idx[0][bslot]];
        if (rs->buf_off[0][bslot] >= b->aligned_len) {
          *out_err = "vertex buffer offset out of range";
          return false;
        }
        vb = b->buffer;
        voff = rs->buf_off[0][bslot];
        vsize = b->aligned_len - voff;
      } else {
        *out_err = "missing vertex input buffer binding";
        return false;
      }
      if ((rs->bound_vb_mask & (1u << bslot)) == 0u || rs->bound_vb_buf[bslot] != vb ||
          rs->bound_vb_off[bslot] != voff || rs->bound_vb_size[bslot] != vsize) {
        /* Pass explicit byte bounds so indexed/indirect draws cannot read past a setBytes slice. */
        w->pfn_cmd_bind_vertex_buffers2(cmd_buf, bslot, 1, &vb, &voff, &vsize, NULL);
        rs->bound_vb_mask |= (1u << bslot);
        rs->bound_vb_buf[bslot] = vb;
        rs->bound_vb_off[bslot] = voff;
        rs->bound_vb_size[bslot] = vsize;
      }
    }
  }

  /* Always synchronize prior color writes/clears before fragment input attachment reads. */
  if (rpso->has_frag && rpso->frag_spv.input_att_mask != 0u) {
    VkMemoryBarrier2 fb_mb = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER_2,
        .srcStageMask = VK_PIPELINE_STAGE_2_COLOR_ATTACHMENT_OUTPUT_BIT,
        .srcAccessMask = VK_ACCESS_2_COLOR_ATTACHMENT_WRITE_BIT,
        .dstStageMask = VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT,
        .dstAccessMask = VK_ACCESS_2_INPUT_ATTACHMENT_READ_BIT,
    };
    VkDependencyInfo fb_dep = {
        .sType = VK_STRUCTURE_TYPE_DEPENDENCY_INFO,
        .dependencyFlags = VK_DEPENDENCY_BY_REGION_BIT,
        .memoryBarrierCount = 1u,
        .pMemoryBarriers = &fb_mb,
    };
    w->pfn_cmd_pipeline_barrier2(cmd_buf, &fb_dep);
  }

  /* Bind descriptor set 0 (vertex) and set 1 (fragment) only when dirty, using partial push masks. */
  if ((dirty & KMTL_DIRTY_VTX_DESC) && stage_has_bindings(&rpso->vtx_spv, 0u, 0u)) {
    bool same_ds0 = (rs->bound_ds_layout[0] == rpso->pipe_layout) &&
                    rpso->ds_is_push[0] && w->has_push_descriptors &&
                    w->pfn_cmd_push_descriptor_set != NULL;
    uint32_t used_buf0 = rpso->vtx_spv.buf_mask[0];
    uint32_t used_tex0 = rpso->vtx_spv.tex_mask[0];
    uint32_t used_samp0 = rpso->vtx_spv.samp_mask[0];
    uint32_t eff_buf0 = same_ds0 ? (rs->dirty_buf_mask[0] & used_buf0) : ~0u;
    uint32_t eff_tex0 = same_ds0 ? (rs->dirty_tex_mask[0] & used_tex0) : ~0u;
    uint32_t eff_samp0 = same_ds0 ? (rs->dirty_samp_mask[0] & used_samp0) : ~0u;
    if (!same_ds0 || (eff_buf0 | eff_tex0 | eff_samp0) != 0u) {
      if (!bind_stage_descriptor_set_ex(
              w, slot, VK_PIPELINE_BIND_POINT_GRAPHICS, rpso->pipe_layout,
              rpso->ds_layouts[0], rpso->ds_is_push[0], 0u, &rpso->vtx_spv, 0u,
              rpso->vtx_is_binary, rpso->vtx_immediate_size > 0u, io_staging_cursor,
              rs->buf_idx[0], rs->buf_off[0], rs->is_bytes[0], rs->bytes_off[0],
              rs->bytes_len[0], rs->tex_idx[0], rs->samp_idx[0], NULL,
              rs->alias_tex_views[0], NULL, NULL,
              eff_buf0, eff_tex0, eff_samp0, ~0u, NULL, ro_const_buf, rs->bytes_ro_mask[0])) {
        *out_err = "failed to bind vertex descriptor set";
        return false;
      }
      rs->bound_ds_layout[0] = rpso->pipe_layout;
      rs->dirty_buf_mask[0] &= ~used_buf0;
      rs->dirty_tex_mask[0] &= ~used_tex0;
      rs->dirty_samp_mask[0] &= ~used_samp0;
    }
  }
  if (rpso->has_frag && (dirty & KMTL_DIRTY_FRAG_DESC) &&
      stage_has_bindings(&rpso->frag_spv, 1u, 0u)) {
    bool same_ds1 = (rs->bound_ds_layout[1] == rpso->pipe_layout) &&
                    rpso->ds_is_push[1] && w->has_push_descriptors &&
                    w->pfn_cmd_push_descriptor_set != NULL;
    uint32_t used_buf1 = rpso->frag_spv.buf_mask[1];
    uint32_t used_tex1 = rpso->frag_spv.tex_mask[1];
    uint32_t used_samp1 = rpso->frag_spv.samp_mask[1];
    uint32_t eff_buf1 = same_ds1 ? (rs->dirty_buf_mask[1] & used_buf1) : ~0u;
    uint32_t eff_tex1 = same_ds1 ? (rs->dirty_tex_mask[1] & used_tex1) : ~0u;
    uint32_t eff_samp1 = same_ds1 ? (rs->dirty_samp_mask[1] & used_samp1) : ~0u;
    if (!same_ds1 || (eff_buf1 | eff_tex1 | eff_samp1) != 0u) {
      if (!bind_stage_descriptor_set_ex(
              w, slot, VK_PIPELINE_BIND_POINT_GRAPHICS, rpso->pipe_layout,
              rpso->ds_layouts[1], rpso->ds_is_push[1], 1u, &rpso->frag_spv, 0u,
              rpso->frag_is_binary, false, io_staging_cursor,
              rs->buf_idx[1], rs->buf_off[1], rs->is_bytes[1], rs->bytes_off[1],
              rs->bytes_len[1], rs->tex_idx[1], rs->samp_idx[1], NULL,
              rs->alias_tex_views[1], rs->color_att_views, rs->color_att_layouts,
              eff_buf1, eff_tex1, eff_samp1, ~0u, NULL, ro_const_buf, rs->bytes_ro_mask[1])) {
        *out_err = "failed to bind fragment descriptor set";
        return false;
      }
      rs->bound_ds_layout[1] = rpso->pipe_layout;
      rs->dirty_buf_mask[1] &= ~used_buf1;
      rs->dirty_tex_mask[1] &= ~used_tex1;
      rs->dirty_samp_mask[1] &= ~used_samp1;
    }
  }

  if (dirty & KMTL_DIRTY_PUSH_CONST) {
    if (rpso->vtx_immediate_size > 0u) {
      uint32_t s = rpso->vtx_immediate_slot;
      uint8_t imm_pc[KIDO_AIR2_MAX_IMMEDIATE_BYTES];
      const uint8_t *bmapped = NULL;
      uint64_t blen = 0ULL;
      uint64_t boff = 0ULL;
      bool bdirty = false;
      /* Restrict immediate push constants to setBytes or CPU-mapped buffers only. */
      if (!rs->is_bytes[0][s] && rs->buf_idx[0][s] >= 0 &&
          (size_t)rs->buf_idx[0][s] < w->buffers_cap && w->buffers[rs->buf_idx[0][s]].active) {
        const vk_buffer_t *b = &w->buffers[rs->buf_idx[0][s]];
        bmapped = buf_cpu_read_ptr(w, b);
        blen = b->aligned_len;
        boff = rs->buf_off[0][s];
        bdirty = b->gpu_dirty;
      }
      if (!kido_vk_pack_immediate_push_data(
              rpso->vtx_immediate_size, w->props.limits.maxPushConstantsSize, rs->is_bytes[0][s],
              rs->bytes_src[0][s], rs->bytes_len[0][s], bmapped, blen, boff, bdirty, imm_pc,
              sizeof(imm_pc))) {
        *out_err = "failed to pack vertex immediate push constants";
        return false;
      }
      vkCmdPushConstants(cmd_buf, rpso->pipe_layout, VK_SHADER_STAGE_VERTEX_BIT, 0,
                         rpso->vtx_immediate_size, imm_pc);
    } else if (rpso->has_push_constants) {
      uint32_t ptr_pc[32] = {0};
      for (uint32_t s = 0; s < 16u; s++) {
        if (rs->is_bytes[0][s]) {
          ptr_pc[s] = KMTL_PTR_TAG_BYTES | s;
          ptr_pc[16u + s] = 0u;
        } else if (rs->buf_idx[0][s] >= 0) {
          ptr_pc[s] = (uint32_t)w->buffers[rs->buf_idx[0][s]].handle;
          ptr_pc[16u + s] = (uint32_t)rs->buf_off[0][s];
        }
      }
      vkCmdPushConstants(cmd_buf, rpso->pipe_layout,
                         VK_SHADER_STAGE_VERTEX_BIT | VK_SHADER_STAGE_FRAGMENT_BIT, 0, sizeof(ptr_pc), ptr_pc);
    }
  }
  rs->dirty_mask = 0u;
  return true;
}
