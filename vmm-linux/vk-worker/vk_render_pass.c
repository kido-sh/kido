/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_worker_internal.h"

VkRenderPass create_fbfetch_render_pass(worker_t *w,
                                               uint32_t color_count,
                                               const VkFormat *color_formats,
                                               const VkAttachmentLoadOp *color_loads,
                                               const VkAttachmentStoreOp *color_stores,
                                               VkFormat depth_format,
                                               VkAttachmentLoadOp depth_load,
                                               VkAttachmentStoreOp depth_store,
                                               VkFormat stencil_format,
                                               VkAttachmentLoadOp stencil_load,
                                               VkAttachmentStoreOp stencil_store,
                                               uint32_t sample_count) {
  VkSampleCountFlagBits vk_samples = VK_SAMPLE_COUNT_1_BIT;
  (void)kido_vk_map_sample_count(sample_count ? sample_count : 1u, &vk_samples);

  VkAttachmentDescription atts[KMTL_MAX_COLOR_ATTACHMENTS + 1u];
  VkAttachmentReference color_refs[KMTL_MAX_COLOR_ATTACHMENTS];
  VkAttachmentReference input_refs[KMTL_MAX_COLOR_ATTACHMENTS];
  uint32_t n_att = 0u;
  for (uint32_t i = 0u; i < color_count; i++) {
    if (color_formats[i] == VK_FORMAT_UNDEFINED) {
      color_refs[i] = (VkAttachmentReference){.attachment = VK_ATTACHMENT_UNUSED, .layout = VK_IMAGE_LAYOUT_UNDEFINED};
      input_refs[i] = (VkAttachmentReference){.attachment = VK_ATTACHMENT_UNUSED, .layout = VK_IMAGE_LAYOUT_UNDEFINED};
      continue;
    }
    uint32_t aidx = n_att++;
    atts[aidx] = (VkAttachmentDescription){
        .format = color_formats[i],
        .samples = vk_samples,
        .loadOp = color_loads ? color_loads[i] : VK_ATTACHMENT_LOAD_OP_LOAD,
        .storeOp = color_stores ? color_stores[i] : VK_ATTACHMENT_STORE_OP_STORE,
        .stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE,
        .stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE,
        .initialLayout = VK_IMAGE_LAYOUT_GENERAL,
        .finalLayout = VK_IMAGE_LAYOUT_GENERAL,
    };
    color_refs[i] = (VkAttachmentReference){.attachment = aidx, .layout = VK_IMAGE_LAYOUT_GENERAL};
    input_refs[i] = (VkAttachmentReference){.attachment = aidx, .layout = VK_IMAGE_LAYOUT_GENERAL};
  }

  bool has_ds = (depth_format != VK_FORMAT_UNDEFINED || stencil_format != VK_FORMAT_UNDEFINED);
  VkAttachmentReference ds_ref = {.attachment = VK_ATTACHMENT_UNUSED, .layout = VK_IMAGE_LAYOUT_UNDEFINED};
  if (has_ds) {
    uint32_t ds_idx = n_att++;
    VkFormat ds_fmt = (depth_format != VK_FORMAT_UNDEFINED) ? depth_format : stencil_format;
    atts[ds_idx] = (VkAttachmentDescription){
        .format = ds_fmt,
        .samples = vk_samples,
        .loadOp = depth_load,
        .storeOp = depth_store,
        .stencilLoadOp = stencil_load,
        .stencilStoreOp = stencil_store,
        .initialLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
        .finalLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
    };
    ds_ref = (VkAttachmentReference){
        .attachment = ds_idx,
        .layout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
    };
  }

  VkSubpassDescription subpass = {
      .flags = w->has_raster_order_color_access
                   ? VK_SUBPASS_DESCRIPTION_RASTERIZATION_ORDER_ATTACHMENT_COLOR_ACCESS_BIT_EXT
                   : 0u,
      .pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS,
      .inputAttachmentCount = color_count,
      .pInputAttachments = color_count ? input_refs : NULL,
      .colorAttachmentCount = color_count,
      .pColorAttachments = color_count ? color_refs : NULL,
      .pDepthStencilAttachment = has_ds ? &ds_ref : NULL,
  };
  VkSubpassDependency dep = {
      .srcSubpass = 0u,
      .dstSubpass = 0u,
      .srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
      .dstStageMask = VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT,
      .srcAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT,
      .dstAccessMask = VK_ACCESS_INPUT_ATTACHMENT_READ_BIT,
      .dependencyFlags = VK_DEPENDENCY_BY_REGION_BIT,
  };
  VkRenderPassCreateInfo rpci = {
      .sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO,
      .attachmentCount = n_att,
      .pAttachments = n_att ? atts : NULL,
      .subpassCount = 1u,
      .pSubpasses = &subpass,
      .dependencyCount = 1u,
      .pDependencies = &dep,
  };
  VkRenderPass out = VK_NULL_HANDLE;
  return (vkCreateRenderPass(w->device, &rpci, NULL, &out) == VK_SUCCESS) ? out : VK_NULL_HANDLE;
}

bool begin_fbfetch_legacy_render_pass(worker_t *w,
                                             vk_cmd_slot_t *slot,
                                             VkCommandBuffer cmd_buf,
                                             uint32_t color_count,
                                             const VkFormat *color_fmts,
                                             const VkAttachmentLoadOp *color_loads,
                                             const VkAttachmentStoreOp *color_stores,
                                             VkFormat depth_fmt,
                                             VkAttachmentLoadOp depth_load,
                                             VkAttachmentStoreOp depth_store,
                                             VkFormat stencil_fmt,
                                             VkAttachmentLoadOp stencil_load,
                                             VkAttachmentStoreOp stencil_store,
                                             uint32_t sample_count,
                                             uint32_t fb_att_count,
                                             const VkImageView *fb_views,
                                             const VkClearValue *clears,
                                             uint32_t width,
                                             uint32_t height,
                                             uint32_t layer_count,
                                             const char **err_out) {
  VkRenderPass lrp = create_fbfetch_render_pass(
      w, color_count, color_fmts, color_loads, color_stores,
      depth_fmt, depth_load, depth_store, stencil_fmt, stencil_load, stencil_store, sample_count);
  if (lrp == VK_NULL_HANDLE || !slot_push_deferred_rp(slot, lrp)) {
    if (lrp != VK_NULL_HANDLE) vkDestroyRenderPass(w->device, lrp, NULL);
    *err_out = "failed creating framebuffer-fetch fallback VkRenderPass";
    return false;
  }
  VkFramebufferCreateInfo fbci = {
      .sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO,
      .renderPass = lrp,
      .attachmentCount = fb_att_count,
      .pAttachments = fb_att_count ? fb_views : NULL,
      .width = width,
      .height = height,
      .layers = layer_count,
  };
  VkFramebuffer lfb = VK_NULL_HANDLE;
  if (vkCreateFramebuffer(w->device, &fbci, NULL, &lfb) != VK_SUCCESS ||
      !slot_push_deferred_fb(slot, lfb)) {
    if (lfb != VK_NULL_HANDLE) vkDestroyFramebuffer(w->device, lfb, NULL);
    *err_out = "failed creating framebuffer-fetch fallback VkFramebuffer";
    return false;
  }
  VkRenderPassBeginInfo rpbi = {
      .sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO,
      .renderPass = lrp,
      .framebuffer = lfb,
      .renderArea = {{0, 0}, {width, height}},
      .clearValueCount = fb_att_count,
      .pClearValues = fb_att_count ? clears : NULL,
  };
  vkCmdBeginRenderPass(cmd_buf, &rpbi, VK_SUBPASS_CONTENTS_INLINE);
  return true;
}


bool repack_active_set_bytes(worker_t *w,
                                    vk_cmd_slot_t *slot,
                                    const bool *bound_is_bytes,
                                    const uint8_t **bound_bytes_src,
                                    uint64_t *bound_bytes_off,
                                    const uint32_t *bound_bytes_len,
                                    uint64_t *staging_cursor) {
  *staging_cursor = 0;
  for (uint32_t s = 0; s < KMTL_MAX_BUFFER_SLOTS; s++) {
    if (!bound_is_bytes[s]) continue;
    if (!slot_ensure_staging(w, slot)) return false;
    uint64_t off = align_up(*staging_cursor, w->staging_align);
    uint64_t end = off + bound_bytes_len[s];
    if (end > w->slot_staging_bytes) return false;
    memcpy(slot->staging_ptr + off, bound_bytes_src[s], bound_bytes_len[s]);
    slot_note_staging_write(slot, end);
    *staging_cursor = end;
    bound_bytes_off[s] = off;
  }
  return true;
}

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
                                      const VkImageView *input_att_views,
                                      const VkImageLayout *input_att_layouts) {
  if (!stage_has_bindings(spv, target_set, extra_ssbo_mask)) return true;

  bool do_push = use_push_desc && w->has_push_descriptors && w->pfn_cmd_push_descriptor_set != NULL;
  VkDescriptorSet dset = VK_NULL_HANDLE;
  if (!do_push && !slot_alloc_desc_set(w, slot, ds_layout, &dset)) return false;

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
  for (uint32_t s = 0; s < KMTL_MAX_BUFFER_SLOTS && nw < KMTL_VK_MAX_SPV_BINDINGS; s++) {
    if (!(extra_ssbo_mask & (1u << s))) continue;
    if (is_bytes[s]) {
      if (!slot->staging_buf) return false;
      dbis[nbi] = (VkDescriptorBufferInfo){slot->staging_buf, bytes_off[s], bytes_len[s]};
    } else {
      if (buf_idx[s] < 0 || (size_t)buf_idx[s] >= w->buffers_cap) return false;
      const vk_buffer_t *vb = &w->buffers[buf_idx[s]];
      if (!vb->active) return false;
      uint64_t desc_off = buf_off[s];
      bool uses_ptr_pc = kido_vk_uses_ptr_pc_subalign(
          is_binary, spv && spv->has_push_constants, has_immediate,
          VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, s, w->staging_align);
      if (uses_ptr_pc) {
        desc_off = buf_off[s] - (buf_off[s] % w->staging_align);
      }
      if (desc_off >= vb->aligned_len) return false;
      uint64_t desc_range = vb->aligned_len - desc_off;
      dbis[nbi] = (VkDescriptorBufferInfo){vb->buffer, desc_off, desc_range};
    }
    writes[nw] = (VkWriteDescriptorSet){
        .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
        .dstSet = dset,
        .dstBinding = s,
        .descriptorCount = 1,
        .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
        .pBufferInfo = &dbis[nbi],
    };
    nbi++;
    nw++;
    written_mask |= (1ULL << s);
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
        if (is_bytes[s]) {
          if (!slot->staging_buf) return false;
          dbis[nbi] = (VkDescriptorBufferInfo){slot->staging_buf, bytes_off[s], bytes_len[s]};
        } else if (buf_idx[s] < 0) {
          if (!w->dummy_buf) return false;
          dbis[nbi] = (VkDescriptorBufferInfo){w->dummy_buf, 0u, 4096u};
        } else {
          if ((size_t)buf_idx[s] >= w->buffers_cap) return false;
          const vk_buffer_t *vb = &w->buffers[buf_idx[s]];
          if (!vb->active) return false;
          uint64_t desc_off = buf_off[s];
          uint64_t req_align = (bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER)
                                   ? w->props.limits.minUniformBufferOffsetAlignment
                                   : w->staging_align;
          if (req_align < 1ULL) req_align = 1ULL;
          bool uses_ptr_pc = kido_vk_uses_ptr_pc_subalign(
              is_binary, spv && spv->has_push_constants, has_immediate,
              bd->desc_type, s, w->staging_align);
          VkBuffer desc_buf = vb->buffer;
          uint64_t desc_range = 0ULL;
          if (uses_ptr_pc) {
            desc_off = buf_off[s] - (buf_off[s] % w->staging_align);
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
              if (!cpu_src || !slot_ensure_staging(w, slot)) return false;
              memcpy(slot->staging_ptr + ar.copy_dst_off, cpu_src + ar.copy_src_off,
                     (size_t)ar.copy_len);
              slot_note_staging_write(slot, *io_staging_cursor);
            }
            desc_buf = slot->staging_buf;
            desc_off = ar.stage_off;
            desc_range = ar.range;
          } else {
            if (desc_off >= vb->aligned_len) return false;
            desc_range = vb->aligned_len - desc_off;
          }
          if (bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER &&
              w->props.limits.maxUniformBufferRange > 0u &&
              desc_range > w->props.limits.maxUniformBufferRange) {
            desc_range = w->props.limits.maxUniformBufferRange;
          }
          dbis[nbi] = (VkDescriptorBufferInfo){desc_buf, desc_off, desc_range};
        }
        writes[nw] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
            .dstSet = dset,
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
        VkImageView iv = VK_NULL_HANDLE;
        VkImageLayout il = (bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE)
                               ? VK_IMAGE_LAYOUT_GENERAL
                               : VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
        if (!tex_idx || tex_idx[tslot] < 0) {
          iv = (bd->image_dim == 2u && w->dummy_view_3d) ? w->dummy_view_3d : w->dummy_view_2d;
          if (iv == VK_NULL_HANDLE) return false;
          il = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
        } else {
          if ((size_t)tex_idx[tslot] >= w->textures_cap) return false;
          vk_texture_t *t = &w->textures[tex_idx[tslot]];
          if (!t->active || t->sample_view == VK_NULL_HANDLE) return false;
          iv = t->sample_view;
        }
        diis[nii] = (VkDescriptorImageInfo){
            .sampler = VK_NULL_HANDLE,
            .imageView = iv,
            .imageLayout = il,
        };
        writes[nw] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
            .dstSet = dset,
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
        diis[nii] = (VkDescriptorImageInfo){
            .sampler = smp,
            .imageView = VK_NULL_HANDLE,
            .imageLayout = VK_IMAGE_LAYOUT_UNDEFINED,
        };
        writes[nw] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
            .dstSet = dset,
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
        VkImageView iv = VK_NULL_HANDLE;
        if (!tex_idx || tex_idx[tslot] < 0) {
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
        diis[nii] = (VkDescriptorImageInfo){
            .sampler = smp,
            .imageView = iv,
            .imageLayout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
        };
        writes[nw] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
            .dstSet = dset,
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
            .dstSet = dset,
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
        ptrdiff_t aidx = accel_idx[bd->binding];
        if (aidx < 0 || (size_t)aidx >= w->accel_structs_cap) return false;
        vk_accel_struct_t *as = &w->accel_structs[aidx];
        if (!as->active || !as->built) return false;
        VkAccelerationStructureKHR vk_as = VK_NULL_HANDLE;
        if (as->kind == KMTL_AS_KIND_TOP) {
          vk_as = as->vk_as;
        } else if (as->kind == KMTL_AS_KIND_BOTTOM) {
          if (!vk_rt_ensure_wrapped_tlas(w->device, &w->mem_props, &w->rt_fn, &w->rt_limits,
                                         slot->cmd_buf, w->has_sync2,
                                         w->pfn_cmd_pipeline_barrier2, as, &vk_as)) {
            return false;
          }
        }
        if (vk_as == VK_NULL_HANDLE) return false;
        as_handles[nas] = vk_as;
        as_writes[nas] = (VkWriteDescriptorSetAccelerationStructureKHR){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET_ACCELERATION_STRUCTURE_KHR,
            .accelerationStructureCount = 1u,
            .pAccelerationStructures = &as_handles[nas],
        };
        writes[nw] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
            .pNext = &as_writes[nas],
            .dstSet = dset,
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

  if (nw > 0) {
    if (do_push) {
      w->pfn_cmd_push_descriptor_set(slot->cmd_buf, bind_point, pipe_layout, target_set, nw, writes);
    } else {
      vkUpdateDescriptorSets(w->device, nw, writes, 0, NULL);
      vkCmdBindDescriptorSets(slot->cmd_buf, bind_point, pipe_layout, target_set, 1, &dset, 0, NULL);
    }
  }
  return true;
}

bool prepare_draw_call(worker_t *w,
                              vk_cmd_slot_t *slot,
                              vk_render_enc_state_t *rs,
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

  if ((dirty & KMTL_DIRTY_PIPELINE) || topo_class != rs->bound_topo_class ||
      rs->bound_pipe == VK_NULL_HANDLE) {
    VkPipeline pipe = get_or_create_render_variant(
        w, rpso, topo_class, rs->fill_mode, rs->depth_clip_mode, rs->using_legacy_rp);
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
        if (!slot->staging_buf || rs->bytes_off[0][bslot] >= w->slot_staging_bytes ||
            rs->bytes_len[0][bslot] > w->slot_staging_bytes - rs->bytes_off[0][bslot]) {
          *out_err = "invalid staging buffer range for vertex bytes";
          return false;
        }
        vb = slot->staging_buf;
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

  /* Bind descriptor set 0 (vertex) and set 1 (fragment) only when dirty. */
  if ((dirty & KMTL_DIRTY_VTX_DESC) &&
      !bind_stage_descriptor_set(w, slot, VK_PIPELINE_BIND_POINT_GRAPHICS, rpso->pipe_layout,
                                 rpso->ds_layouts[0], rpso->ds_is_push[0], 0u, &rpso->vtx_spv, 0u,
                                 rpso->vtx_is_binary, rpso->vtx_immediate_size > 0u, io_staging_cursor,
                                 rs->buf_idx[0], rs->buf_off[0], rs->is_bytes[0], rs->bytes_off[0],
                                 rs->bytes_len[0], rs->tex_idx[0], rs->samp_idx[0], NULL, NULL, NULL)) {
    *out_err = "failed to bind vertex descriptor set";
    return false;
  }
  if (rpso->has_frag && (dirty & KMTL_DIRTY_FRAG_DESC) &&
      !bind_stage_descriptor_set(w, slot, VK_PIPELINE_BIND_POINT_GRAPHICS, rpso->pipe_layout,
                                 rpso->ds_layouts[1], rpso->ds_is_push[1], 1u, &rpso->frag_spv, 0u,
                                 rpso->frag_is_binary, false, io_staging_cursor,
                                 rs->buf_idx[1], rs->buf_off[1], rs->is_bytes[1], rs->bytes_off[1],
                                 rs->bytes_len[1], rs->tex_idx[1], rs->samp_idx[1], NULL,
                                 rs->color_att_views, rs->color_att_layouts)) {
    *out_err = "failed to bind fragment descriptor set";
    return false;
  }

  if (dirty & KMTL_DIRTY_PUSH_CONST) {
    if (rpso->vtx_immediate_size > 0u) {
      uint32_t s = rpso->vtx_immediate_slot;
      uint8_t imm_pc[KIDO_AIR2_MAX_IMMEDIATE_BYTES];
      const uint8_t *bmapped = NULL;
      uint64_t blen = 0ULL;
      uint64_t boff = 0ULL;
      bool bdirty = false;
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

bool flush_commit_chunk(worker_t *w,
                               vk_cmd_slot_t *slot,
                               bool *bound_is_bytes,
                               const uint8_t **bound_bytes_src,
                               uint64_t *bound_bytes_off,
                               const uint32_t *bound_bytes_len,
                               uint64_t *staging_cursor,
                               uint32_t *chunk_dispatches,
                               uint64_t *chunk_workgroups,
                               bool *any_gpu_cmd,
                               bool *did_intermediate_flush,
                               uint64_t *first_submit_ns,
                               bool *use_ts,
                               bool *submitted_pending) {
  VkCommandBuffer cmd_buf = slot->cmd_buf;
  if (vkEndCommandBuffer(cmd_buf) != VK_SUCCESS) return false;
  if (!*did_intermediate_flush) *first_submit_ns = monotonic_ns();
  vkResetFences(w->device, 1, &slot->fence);
  VkSubmitInfo si = {
      .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
      .commandBufferCount = 1,
      .pCommandBuffers = &cmd_buf,
  };
  if (vkQueueSubmit(w->queue, 1, &si, slot->fence) != VK_SUCCESS) return false;
  *submitted_pending = true;
  if (vkWaitForFences(w->device, 1, &slot->fence, VK_TRUE, worker_fence_timeout_ns(w)) != VK_SUCCESS) {
    return false;
  }
  *submitted_pending = false;

  /* Retire any earlier FIFO slots that completed ahead of this chunk before freeing deferred objects. */
  if (w->slots_in_flight > 0 && !poll_retire_completed(w)) return false;

  if (w->slots_in_flight == 0) {
    slot_destroy_deferred(w, slot);
    worker_bump_sync_epoch(w);
  }

  slot_reset_desc_pools(w, slot);
  vkResetCommandBuffer(cmd_buf, 0);
  VkCommandBufferBeginInfo cbbi = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
      .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
  };
  if (vkBeginCommandBuffer(cmd_buf, &cbbi) != VK_SUCCESS) return false;

  *chunk_dispatches = 0;
  *chunk_workgroups = 0;
  *any_gpu_cmd = false;
  *did_intermediate_flush = true;
  *use_ts = false;
  (void)slot_snapshot_tex_layouts(w, slot);
  slot_scrub_staging(w, slot);

  return repack_active_set_bytes(w, slot, bound_is_bytes, bound_bytes_src, bound_bytes_off,
                                 bound_bytes_len, staging_cursor);
}

static uint32_t clamp_clear_u32(double v) {
  if (!isfinite(v) || v <= 0.0) return 0u;
  if (v >= (double)UINT32_MAX) return UINT32_MAX;
  return (uint32_t)v;
}

static int32_t clamp_clear_i32(double v) {
  if (!isfinite(v)) return 0;
  if (v <= (double)INT32_MIN) return INT32_MIN;
  if (v >= (double)INT32_MAX) return INT32_MAX;
  return (int32_t)v;
}

static float clamp_clear_f32(double v) {
  if (!isfinite(v)) return 0.0f;
  if (v < -(double)FLT_MAX) return -FLT_MAX;
  if (v > (double)FLT_MAX) return FLT_MAX;
  return (float)v;
}

void fail_early_replied_queue(worker_t *w, vk_queue_t *q, uint64_t seq,
                                     int32_t err_code, bool can_drain) {
  bool prior_done = (w->slots_in_flight == 0u);
  if (can_drain && !prior_done) {
    prior_done = drain_all_inflight(w);
  }
  q->last_error = prior_done ? err_code : KMTL_ERR_GPU;
  uint64_t err_seq = seq;
  if (!prior_done && q->completed_seq + 1ULL < err_seq) {
    /* Earlier submissions did not retire cleanly; mark the uncompleted range failed. */
    err_seq = q->completed_seq + 1ULL;
  }
  if (prior_done && seq > q->completed_seq) {
    q->completed_seq = seq;
  }
  struct kmtl_queue_completion *cslot = queue_comp_slot(w, q);
  if (cslot) {
    __atomic_store_n(&cslot->last_error, q->last_error, __ATOMIC_RELAXED);
    uint64_t prev_err_seq = __atomic_load_n(&cslot->error_seq, __ATOMIC_RELAXED);
    if (err_seq > 0ULL && (prev_err_seq == 0ULL || err_seq < prev_err_seq)) {
      __atomic_store_n(&cslot->error_seq, err_seq, __ATOMIC_RELAXED);
    }
    uint64_t prev_comp = __atomic_load_n(&cslot->completed_seq, __ATOMIC_RELAXED);
    if (seq > prev_comp) {
      __atomic_store_n(&cslot->completed_seq, seq, __ATOMIC_RELEASE);
    } else {
      __atomic_thread_fence(__ATOMIC_RELEASE);
    }
  }
}

typedef struct {
  size_t bidx;
  VkPipelineStageFlags2 stage;
  VkAccessFlags2 access;
  bool is_write;
} rp_buf_sync_ent_t;

typedef struct {
  vk_image_backing_t *bk;
  uint32_t mip;
  VkImageLayout layout;
  VkPipelineStageFlags2 stage;
  VkAccessFlags2 access;
  bool is_write;
} rp_tex_sync_ent_t;

static void rp_accum_buf_sync(worker_t *w,
                              VkCommandBuffer cb,
                              vk_barrier_batch_t *batch,
                              rp_buf_sync_ent_t *ents,
                              uint32_t *n_ents,
                              uint32_t cap,
                              size_t bidx,
                              VkPipelineStageFlags2 stage,
                              VkAccessFlags2 access,
                              bool is_write,
                              uint64_t enc_id) {
  if (stage == 0ULL) return;
  for (uint32_t i = 0u; i < *n_ents; i++) {
    if (ents[i].bidx == bidx) {
      ents[i].stage |= stage;
      ents[i].access |= access;
      if (is_write) ents[i].is_write = true;
      return;
    }
  }
  if (*n_ents < cap) {
    ents[(*n_ents)++] = (rp_buf_sync_ent_t){
        .bidx = bidx,
        .stage = stage,
        .access = access,
        .is_write = is_write,
    };
  } else {
    vk_barrier_buf_access(w, cb, batch, &w->buffers[bidx], stage, access, is_write, enc_id, false);
  }
}

static void rp_accum_tex_sync(worker_t *w,
                              VkCommandBuffer cb,
                              vk_barrier_batch_t *batch,
                              rp_tex_sync_ent_t *ents,
                              uint32_t *n_ents,
                              uint32_t cap,
                              vk_image_backing_t *bk,
                              uint32_t mip,
                              VkImageLayout layout,
                              VkPipelineStageFlags2 stage,
                              VkAccessFlags2 access,
                              bool is_write,
                              uint64_t enc_id) {
  for (uint32_t i = 0u; i < *n_ents; i++) {
    if (ents[i].bk == bk && ents[i].mip == mip) {
      ents[i].stage |= stage;
      ents[i].access |= access;
      if (is_write) {
        ents[i].is_write = true;
        ents[i].layout = VK_IMAGE_LAYOUT_GENERAL;
      }
      return;
    }
  }
  if (*n_ents < cap) {
    ents[(*n_ents)++] = (rp_tex_sync_ent_t){
        .bk = bk,
        .mip = mip,
        .layout = layout,
        .stage = stage,
        .access = access,
        .is_write = is_write,
    };
  } else {
    vk_barrier_image_access(w, cb, batch, bk, mip, 1u, layout, stage, access, is_write, enc_id, false);
  }
}

static bool sync_compute_dispatch_resources(worker_t *w,
                                            vk_cmd_slot_t *slot,
                                            VkCommandBuffer cmd_buf,
                                            const vk_pipeline_t *cur_pso,
                                            const ptrdiff_t *bound_buf_idx,
                                            const bool *bound_is_bytes,
                                            const ptrdiff_t *comp_tex_idx,
                                            ptrdiff_t indirect_buf_idx,
                                            uint64_t enc_id,
                                            bool concurrent) {
  vk_barrier_batch_t batch;
  vk_barrier_batch_init(&batch);

  if (indirect_buf_idx >= 0 && (size_t)indirect_buf_idx < w->buffers_cap &&
      w->buffers[indirect_buf_idx].active) {
    vk_barrier_buf_access(w, cmd_buf, &batch, &w->buffers[indirect_buf_idx],
                          VK_PIPELINE_STAGE_2_DRAW_INDIRECT_BIT,
                          VK_ACCESS_2_INDIRECT_COMMAND_READ_BIT,
                          false, enc_id, concurrent);
  }

  /* Deduplicate bound buffers across slots before emitting barriers. */
  size_t ub_idx[KMTL_MAX_BUFFER_SLOTS];
  bool ub_wr[KMTL_MAX_BUFFER_SLOTS];
  uint32_t n_ub = 0u;
  uint32_t all_buf_mask = cur_pso->binding_mask | cur_pso->spv_info.buf_mask[0];
  for (uint32_t s = 0u; s < KMTL_MAX_BUFFER_SLOTS; s++) {
    if (!(all_buf_mask & (1u << s)) || bound_is_bytes[s] || bound_buf_idx[s] < 0) continue;
    bool is_wr = (cur_pso->readonly_mask & (1u << s)) == 0u;
    for (uint32_t bi = 0u; bi < cur_pso->spv_info.num_bindings; bi++) {
      const kido_spv_binding_t *bd = &cur_pso->spv_info.bindings[bi];
      if (bd->set == 0u && bd->binding == s &&
          (bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER ||
           bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER)) {
        if (!bd->readonly) is_wr = true;
      }
    }
    size_t bidx = (size_t)bound_buf_idx[s];
    bool found = false;
    for (uint32_t k = 0u; k < n_ub; k++) {
      if (ub_idx[k] == bidx) {
        if (is_wr) ub_wr[k] = true;
        found = true;
        break;
      }
    }
    if (!found && n_ub < KMTL_MAX_BUFFER_SLOTS) {
      ub_idx[n_ub] = bidx;
      ub_wr[n_ub] = is_wr;
      n_ub++;
    }
  }
  for (uint32_t k = 0u; k < n_ub; k++) {
    VkAccessFlags2 acc = ub_wr[k]
                             ? (VK_ACCESS_2_SHADER_READ_BIT | VK_ACCESS_2_SHADER_WRITE_BIT)
                             : VK_ACCESS_2_SHADER_READ_BIT;
    vk_barrier_buf_access(w, cmd_buf, &batch, &w->buffers[ub_idx[k]],
                          VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT, acc, ub_wr[k],
                          enc_id, concurrent);
  }

  /* Deduplicate bound textures and ensure deferred clears + layout transitions. */
  vk_image_backing_t *ut_bk[KMTL_VK_MAX_GFX_TEXTURES];
  uint32_t ut_base[KMTL_VK_MAX_GFX_TEXTURES];
  uint32_t ut_cnt[KMTL_VK_MAX_GFX_TEXTURES];
  bool ut_stor[KMTL_VK_MAX_GFX_TEXTURES];
  uint32_t n_ut = 0u;
  for (uint32_t t = 0u; t < KMTL_VK_MAX_GFX_TEXTURES; t++) {
    if (!(cur_pso->spv_info.tex_mask[0] & (1u << t)) || comp_tex_idx[t] < 0) continue;
    vk_texture_t *tx = &w->textures[comp_tex_idx[t]];
    if (!cmd_ensure_backing_cleared(w, cmd_buf, tx->backing, tx->base_level, tx->mip_levels, slot)) {
      return false;
    }
    bool is_stor = (cur_pso->spv_info.storage_tex_mask[0] & (1u << t)) != 0u;
    bool found = false;
    for (uint32_t k = 0u; k < n_ut; k++) {
      if (ut_bk[k] == tx->backing && ut_base[k] == tx->base_level && ut_cnt[k] == tx->mip_levels) {
        if (is_stor) ut_stor[k] = true;
        found = true;
        break;
      }
    }
    if (!found && n_ut < KMTL_VK_MAX_GFX_TEXTURES) {
      ut_bk[n_ut] = tx->backing;
      ut_base[n_ut] = tx->base_level;
      ut_cnt[n_ut] = tx->mip_levels;
      ut_stor[n_ut] = is_stor;
      n_ut++;
    }
  }
  for (uint32_t k = 0u; k < n_ut; k++) {
    VkImageLayout want = ut_stor[k] ? VK_IMAGE_LAYOUT_GENERAL : VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
    VkAccessFlags2 acc = ut_stor[k]
                             ? (VK_ACCESS_2_SHADER_STORAGE_READ_BIT | VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT)
                             : VK_ACCESS_2_SHADER_SAMPLED_READ_BIT;
    vk_barrier_image_access(w, cmd_buf, &batch, ut_bk[k], ut_base[k], ut_cnt[k], want,
                            VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT, acc, ut_stor[k],
                            enc_id, concurrent);
  }
  vk_barrier_batch_flush(w, cmd_buf, &batch);
  return true;
}

bool handle_commit(worker_t *w,
                          const struct kmtl_req_hdr *req,
                          const uint8_t *stream,
                          uint32_t stream_len,
                          uint32_t out_cap,
                          bool host_preflushed) {
  if (!has_client(w, req->client_id)) {
    return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  }
  vk_queue_t *q = find_queue(w, req->handle, req->client_id);
  if (!q) {
    return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown queue handle", out_cap);
  }
  if ((req->arg0 & ~(KMTL_COMMIT_WAIT_COMPLETED | KMTL_COMMIT_WAIT_SCHEDULED)) != 0) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "unsupported commit flags", out_cap);
  }
  if (stream_len > KMTL_MAX_CMD_PAYLOAD) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "command stream exceeds limit", out_cap);
  }

  /* Opportunistically retire completed slots, and enforce optional control-plane quota. */
  if (!poll_retire_completed(w)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "previous GPU command buffer failed or timed out", out_cap);
    return false;
  }
  if (w->max_inflight_cmds > 0 && w->slots_in_flight >= w->max_inflight_cmds) {
    if (!retire_oldest_slot(w, NULL)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "previous GPU command buffer failed or timed out", out_cap);
      return false;
    }
  }
  vk_cmd_slot_t *slot = cmd_slot_acquire(w);
  if (!slot && w->slots_in_flight > 0) {
    if (!retire_oldest_slot(w, NULL)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "previous GPU command buffer failed or timed out", out_cap);
      return false;
    }
    slot = cmd_slot_acquire(w);
  }
  if (!slot) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed to allocate command buffer slot", out_cap);
  }
  slot_clear_tracking(slot);

  uint64_t touch_gen = ++w->commit_gen;
  if (touch_gen == 0) {
    for (size_t i = 0; i < w->buffers_cap; i++) w->buffers[i].last_touch_gen = 0;
    for (size_t i = 0; i < w->pipelines_cap; i++) w->pipelines[i].last_touch_gen = 0;
    for (size_t i = 0; i < w->textures_cap; i++) w->textures[i].last_touch_gen = 0;
    for (size_t i = 0; i < w->samplers_cap; i++) w->samplers[i].last_touch_gen = 0;
    for (size_t i = 0; i < w->render_pipelines_cap; i++) w->render_pipelines[i].last_touch_gen = 0;
    for (size_t i = 0; i < w->accel_structs_cap; i++) w->accel_structs[i].last_touch_gen = 0;
    touch_gen = ++w->commit_gen;
  }

  bool bad = false;
  int32_t bad_status = KMTL_ERR_INVAL;
  const char *bad_reason = "invalid command stream";
  uint64_t g_bytes_align = gfx_bytes_align(w);

  #define TOUCH_BUF_IDX(BIDX, WR)                                           \
    do {                                                                    \
      size_t bidx_ = (BIDX);                                                \
      if (bidx_ >= w->buffers_cap || !w->buffers[bidx_].active) {           \
        bad = true;                                                         \
        bad_reason = "buffer slot index out of range";                      \
        break;                                                              \
      }                                                                     \
      vk_buffer_t *tb_ = &w->buffers[bidx_];                                \
      if (tb_->last_touch_gen == touch_gen) {                               \
        if (WR) slot->touched_written[tb_->last_touch_pos] = true;          \
      } else {                                                              \
        size_t pos_ = 0;                                                    \
        if (!slot_push_touched_buf(slot, bidx_, (WR), &pos_)) {             \
          bad = true;                                                       \
          bad_status = KMTL_ERR_NOMEM;                                      \
          bad_reason = "host OOM tracking command buffer buffers";          \
        } else {                                                            \
          tb_->last_touch_gen = touch_gen;                                  \
          tb_->last_touch_pos = pos_;                                       \
        }                                                                   \
      }                                                                     \
    } while (0)

  #define TOUCH_PSO_IDX(PIDX)                                               \
    do {                                                                    \
      size_t pidx_ = (PIDX);                                                \
      if (pidx_ >= w->pipelines_cap || !w->pipelines[pidx_].active) {       \
        bad = true;                                                         \
        bad_reason = "pipeline slot index out of range";                    \
        break;                                                              \
      }                                                                     \
      vk_pipeline_t *tp_ = &w->pipelines[pidx_];                            \
      if (tp_->last_touch_gen != touch_gen) {                               \
        if (!slot_push_size(&slot->used_pso_idx, &slot->n_used_psos,        \
                            &slot->cap_used_psos, pidx_)) {                 \
          bad = true;                                                       \
          bad_status = KMTL_ERR_NOMEM;                                      \
          bad_reason = "host OOM tracking command buffer pipelines";        \
        } else {                                                            \
          tp_->last_touch_gen = touch_gen;                                  \
        }                                                                   \
      }                                                                     \
    } while (0)

  #define TOUCH_TEX_IDX(TIDX)                                               \
    do {                                                                    \
      size_t tidx_ = (TIDX);                                                \
      if (tidx_ >= w->textures_cap || !w->textures[tidx_].active) {         \
        bad = true;                                                         \
        bad_reason = "texture slot index out of range";                     \
        break;                                                              \
      }                                                                     \
      vk_texture_t *tt_ = &w->textures[tidx_];                              \
      if (tt_->last_touch_gen != touch_gen) {                               \
        if (!slot_push_size(&slot->used_tex_idx, &slot->n_used_texs,        \
                            &slot->cap_used_texs, tidx_)) {                 \
          bad = true;                                                       \
          bad_status = KMTL_ERR_NOMEM;                                      \
          bad_reason = "host OOM tracking command buffer textures";         \
        } else {                                                            \
          tt_->last_touch_gen = touch_gen;                                  \
        }                                                                   \
      }                                                                     \
    } while (0)

  #define TOUCH_SAMP_IDX(SIDX)                                              \
    do {                                                                    \
      size_t sidx_ = (SIDX);                                                \
      if (sidx_ >= w->samplers_cap || !w->samplers[sidx_].active) {         \
        bad = true;                                                         \
        bad_reason = "sampler slot index out of range";                     \
        break;                                                              \
      }                                                                     \
      vk_sampler_t *ts_ = &w->samplers[sidx_];                              \
      if (ts_->last_touch_gen != touch_gen) {                               \
        if (!slot_push_size(&slot->used_samp_idx, &slot->n_used_samps,      \
                            &slot->cap_used_samps, sidx_)) {                \
          bad = true;                                                       \
          bad_status = KMTL_ERR_NOMEM;                                      \
          bad_reason = "host OOM tracking command buffer samplers";         \
        } else {                                                            \
          ts_->last_touch_gen = touch_gen;                                  \
        }                                                                   \
      }                                                                     \
    } while (0)

  #define TOUCH_RPSO_IDX(RIDX)                                              \
    do {                                                                    \
      size_t ridx_ = (RIDX);                                                \
      if (ridx_ >= w->render_pipelines_cap ||                               \
          !w->render_pipelines[ridx_].active) {                             \
        bad = true;                                                         \
        bad_reason = "render pipeline slot index out of range";             \
        break;                                                              \
      }                                                                     \
      vk_render_pipeline_t *tr_ = &w->render_pipelines[ridx_];              \
      if (tr_->last_touch_gen != touch_gen) {                               \
        if (!slot_push_size(&slot->used_rpso_idx, &slot->n_used_rpsos,      \
                            &slot->cap_used_rpsos, ridx_)) {                \
          bad = true;                                                       \
          bad_status = KMTL_ERR_NOMEM;                                      \
          bad_reason = "host OOM tracking command buffer render pipelines"; \
        } else {                                                            \
          tr_->last_touch_gen = touch_gen;                                  \
        }                                                                   \
      }                                                                     \
    } while (0)

  #define TOUCH_AS_IDX(AIDX)                                                \
    do {                                                                    \
      size_t aidx_ = (AIDX);                                                \
      if (aidx_ >= w->accel_structs_cap || !w->accel_structs[aidx_].active) { \
        bad = true;                                                         \
        bad_reason = "acceleration structure slot index out of range";      \
        break;                                                              \
      }                                                                     \
      vk_accel_struct_t *ta_ = &w->accel_structs[aidx_];                    \
      if (ta_->last_touch_gen != touch_gen) {                               \
        if (!slot_push_size(&slot->used_as_idx, &slot->n_used_as,           \
                            &slot->cap_used_as, aidx_)) {                   \
          bad = true;                                                       \
          bad_status = KMTL_ERR_NOMEM;                                      \
          bad_reason = "host OOM tracking command buffer accel structs";    \
        } else {                                                            \
          ta_->last_touch_gen = touch_gen;                                  \
        }                                                                   \
      }                                                                     \
    } while (0)

  /* Pass 1: Validate full stream and collect touched resources with zero GPU side effects. */
  {
    bool in_comp = false, in_blit = false, in_render = false, in_accel = false;
    uint32_t rp_color_att_mask = 0u;
    uint32_t rp_occ_queries = 0u;
    uint64_t rp_stage_cursor = 0ULL;
    ptrdiff_t cur_pso_idx = -1;
    ptrdiff_t cur_rpso_idx = -1;
    ptrdiff_t bound_buf_idx[KMTL_MAX_BUFFER_SLOTS];
    ptrdiff_t comp_accel_idx[KMTL_MAX_BUFFER_SLOTS];
    for (uint32_t s = 0; s < KMTL_MAX_BUFFER_SLOTS; s++) {
      bound_buf_idx[s] = -1;
      comp_accel_idx[s] = -1;
    }
    uint64_t bound_off[KMTL_MAX_BUFFER_SLOTS] = {0};
    bool bound_is_bytes[KMTL_MAX_BUFFER_SLOTS] = {false};
    uint32_t bound_bytes_len[KMTL_MAX_BUFFER_SLOTS] = {0};
    uint32_t tg_mem_lengths[KMTL_MAX_BUFFER_SLOTS] = {0};
    ptrdiff_t comp_tex_idx[KMTL_VK_MAX_GFX_TEXTURES];
    ptrdiff_t comp_samp_idx[KMTL_VK_MAX_GFX_SAMPLERS];
    for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_TEXTURES; i++) comp_tex_idx[i] = -1;
    for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_SAMPLERS; i++) comp_samp_idx[i] = -1;

    /* Render pass validation tracking (0=vertex, 1=fragment). */
    ptrdiff_t r_buf_idx[2][KMTL_MAX_BUFFER_SLOTS];
    uint64_t r_buf_off[2][KMTL_MAX_BUFFER_SLOTS];
    bool r_is_bytes[2][KMTL_MAX_BUFFER_SLOTS];
    uint32_t r_bytes_len[2][KMTL_MAX_BUFFER_SLOTS];
    ptrdiff_t r_tex_idx[2][KMTL_VK_MAX_GFX_TEXTURES];
    ptrdiff_t r_samp_idx[2][KMTL_VK_MAX_GFX_SAMPLERS];
    memset(r_buf_off, 0, sizeof(r_buf_off));
    memset(r_is_bytes, 0, sizeof(r_is_bytes));
    memset(r_bytes_len, 0, sizeof(r_bytes_len));
    for (uint32_t st = 0; st < 2u; st++) {
      for (uint32_t i = 0; i < KMTL_MAX_BUFFER_SLOTS; i++) r_buf_idx[st][i] = -1;
      for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_TEXTURES; i++) r_tex_idx[st][i] = -1;
      for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_SAMPLERS; i++) r_samp_idx[st][i] = -1;
    }

    size_t pos = 0;
    while (pos < stream_len && !bad) {
      if (stream_len - pos < sizeof(struct kmtl_cmd_hdr)) { bad = true; break; }
      struct kmtl_cmd_hdr hdr;
      memcpy(&hdr, stream + pos, sizeof(hdr));
      if (hdr.size < sizeof(hdr) || (hdr.size & 7u) != 0 || hdr.size > stream_len - pos) {
        bad = true;
        break;
      }
      if (!w->has_graphics && is_graphics_cmd_op(hdr.op)) {
        bad = true;
        bad_status = KMTL_ERR_UNSUPP;
        bad_reason = "graphics commands disabled on compute-only worker";
        break;
      }
      const uint8_t *rec = stream + pos;
      pos += hdr.size;

      switch (hdr.op) {
      case KMTL_CMD_BEGIN_COMPUTE:
        if (in_comp || in_blit || in_render || in_accel) { bad = true; break; }
        in_comp = true;
        cur_pso_idx = -1;
        for (uint32_t s = 0; s < KMTL_MAX_BUFFER_SLOTS; s++) {
          bound_buf_idx[s] = -1;
          comp_accel_idx[s] = -1;
        }
        for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_TEXTURES; i++) comp_tex_idx[i] = -1;
        for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_SAMPLERS; i++) comp_samp_idx[i] = -1;
        memset(bound_off, 0, sizeof(bound_off));
        memset(bound_is_bytes, 0, sizeof(bound_is_bytes));
        memset(bound_bytes_len, 0, sizeof(bound_bytes_len));
        memset(tg_mem_lengths, 0, sizeof(tg_mem_lengths));
        break;

      case KMTL_CMD_BEGIN_BLIT:
        if (in_comp || in_blit || in_render || in_accel) { bad = true; break; }
        in_blit = true;
        break;

      case KMTL_CMD_BEGIN_ACCEL_STRUCT:
        if (!w->has_raytracing) {
          bad = true;
          bad_status = KMTL_ERR_UNSUPP;
          bad_reason = "raytracing acceleration structures unsupported on device";
          break;
        }
        if (in_comp || in_blit || in_render || in_accel) { bad = true; break; }
        in_accel = true;
        break;

      case KMTL_CMD_END_ENCODER:
        in_comp = false;
        in_blit = false;
        in_render = false;
        in_accel = false;
        cur_pso_idx = -1;
        cur_rpso_idx = -1;
        break;

      case KMTL_CMD_BUILD_ACCEL_STRUCT: {
        if (!w->has_raytracing) {
          bad = true;
          bad_status = KMTL_ERR_UNSUPP;
          bad_reason = "raytracing acceleration structures unsupported on device";
          break;
        }
        if (!in_accel || hdr.size < sizeof(struct kmtl_cmd_build_accel_struct)) {
          bad = true;
          break;
        }
        struct kmtl_cmd_build_accel_struct c;
        memcpy(&c, rec, sizeof(c));
        ptrdiff_t dst_idx = find_accel_struct_idx(w, c.dst_as_handle, req->client_id);
        ptrdiff_t scr_idx = find_buffer_idx(w, c.scratch_buf_handle, req->client_id);
        uint64_t scr_len = (scr_idx >= 0) ? (w->buffers[scr_idx].requested_len
                                                 ? w->buffers[scr_idx].requested_len
                                                 : w->buffers[scr_idx].aligned_len)
                                          : 0u;
        if (dst_idx < 0 || scr_idx < 0 || c.scratch_buf_offset >= scr_len) {
          bad = true;
          bad_reason = "invalid acceleration structure or scratch buffer handle";
          break;
        }
        TOUCH_AS_IDX((size_t)dst_idx);
        TOUCH_BUF_IDX((size_t)scr_idx, true);
        if (bad) break;

        size_t avail_extra = hdr.size - sizeof(c);
        if (c.desc.kind == KMTL_AS_KIND_BOTTOM) {
          if (c.desc.geometry_count == 0u || c.desc.geometry_count > KMTL_MAX_AS_GEOMETRIES ||
              (size_t)c.desc.geometry_count * sizeof(struct kmtl_accel_tri_geom) > avail_extra) {
            bad = true;
            bad_reason = "invalid BLAS geometry count";
            break;
          }
          for (uint32_t gi = 0; gi < c.desc.geometry_count && !bad; gi++) {
            struct kmtl_accel_tri_geom g;
            memcpy(&g, rec + sizeof(c) + (size_t)gi * sizeof(g), sizeof(g));
            ptrdiff_t vb = find_buffer_idx(w, g.vertex_buf_handle, req->client_id);
            if (vb < 0) { bad = true; bad_reason = "invalid BLAS vertex buffer"; break; }
            TOUCH_BUF_IDX((size_t)vb, false);
            uint64_t vb_len = w->buffers[vb].requested_len ? w->buffers[vb].requested_len
                                                           : w->buffers[vb].aligned_len;
            uint64_t ib_len = 0u, tb_len = 0u;
            if (g.index_buf_handle != 0u) {
              ptrdiff_t ib = find_buffer_idx(w, g.index_buf_handle, req->client_id);
              if (ib < 0) { bad = true; bad_reason = "invalid BLAS index buffer"; break; }
              ib_len = w->buffers[ib].requested_len ? w->buffers[ib].requested_len
                                                    : w->buffers[ib].aligned_len;
              TOUCH_BUF_IDX((size_t)ib, false);
            }
            if (g.transform_buf_handle != 0u) {
              ptrdiff_t tb = find_buffer_idx(w, g.transform_buf_handle, req->client_id);
              if (tb < 0) { bad = true; bad_reason = "invalid BLAS transform buffer"; break; }
              tb_len = w->buffers[tb].requested_len ? w->buffers[tb].requested_len
                                                    : w->buffers[tb].aligned_len;
              TOUCH_BUF_IDX((size_t)tb, false);
            }
            if (!bad && !kido_rt_validate_tri_geom(&g, true, vb_len, ib_len, tb_len,
                                                   w->rt_limits.max_primitive_count, NULL)) {
              bad = true;
              bad_reason = "BLAS geometry bounds or format validation failed";
            }
          }
        } else if (c.desc.kind == KMTL_AS_KIND_TOP) {
          if (c.desc.instance_count > KMTL_MAX_AS_INSTANCES ||
              c.desc.blas_count > KMTL_MAX_AS_BLAS_REFS ||
              (size_t)c.desc.blas_count * sizeof(uint64_t) > avail_extra) {
            bad = true;
            bad_reason = "invalid TLAS instance or BLAS reference count";
            break;
          }
          if (c.desc.instance_count > 0u) {
            ptrdiff_t ib = find_buffer_idx(w, c.desc.instance_buf_handle, req->client_id);
            uint64_t ib_len = (ib >= 0) ? (w->buffers[ib].requested_len
                                               ? w->buffers[ib].requested_len
                                               : w->buffers[ib].aligned_len)
                                        : 0u;
            if (ib < 0 || c.desc.instance_buf_offset >= ib_len) {
              bad = true;
              bad_reason = "invalid TLAS instance descriptor buffer";
              break;
            }
            TOUCH_BUF_IDX((size_t)ib, false);
          }
          for (uint32_t bi = 0; bi < c.desc.blas_count && !bad; bi++) {
            uint64_t bh = 0u;
            memcpy(&bh, rec + sizeof(c) + (size_t)bi * sizeof(uint64_t), sizeof(uint64_t));
            ptrdiff_t bidx = find_accel_struct_idx(w, bh, req->client_id);
            if (bidx < 0) {
              bad = true;
              bad_reason = "invalid BLAS reference in TLAS build";
              break;
            }
            TOUCH_AS_IDX((size_t)bidx);
          }
        } else {
          bad = true;
          bad_reason = "invalid acceleration structure build kind";
        }
        break;
      }

      case KMTL_CMD_SET_COMPUTE_ACCEL_STRUCT: {
        if (!w->has_raytracing) {
          bad = true;
          bad_status = KMTL_ERR_UNSUPP;
          bad_reason = "raytracing acceleration structures unsupported on device";
          break;
        }
        if (!in_comp || hdr.size < sizeof(struct kmtl_cmd_set_accel_struct)) {
          bad = true;
          break;
        }
        struct kmtl_cmd_set_accel_struct c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_BUFFER_SLOTS) { bad = true; break; }
        if (c.as_handle == 0u) {
          comp_accel_idx[c.index] = -1;
        } else {
          ptrdiff_t aidx = find_accel_struct_idx(w, c.as_handle, req->client_id);
          if (aidx < 0) {
            bad = true;
            bad_reason = "unknown acceleration structure handle";
            break;
          }
          comp_accel_idx[c.index] = aidx;
        }
        break;
      }

      case KMTL_CMD_SET_PIPELINE: {
        if (!in_comp || hdr.size < sizeof(struct kmtl_cmd_set_pipeline)) { bad = true; break; }
        struct kmtl_cmd_set_pipeline c;
        memcpy(&c, rec, sizeof(c));
        ptrdiff_t pidx = find_pipeline_idx(w, c.pso_handle, req->client_id);
        if (pidx < 0) { bad = true; bad_reason = "unknown pipeline handle"; break; }
        cur_pso_idx = pidx;
        break;
      }

      case KMTL_CMD_SET_BUFFER: {
        if (!in_comp || hdr.size < sizeof(struct kmtl_cmd_set_buffer)) { bad = true; break; }
        struct kmtl_cmd_set_buffer c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_BUFFER_SLOTS) { bad = true; break; }
        bound_is_bytes[c.index] = false;
        bound_bytes_len[c.index] = 0;
        if (c.buf_handle == 0) {
          bound_buf_idx[c.index] = -1;
          bound_off[c.index] = 0;
        } else {
          ptrdiff_t bidx = find_buffer_idx(w, c.buf_handle, req->client_id);
          if (bidx < 0 || c.offset >= w->buffers[bidx].aligned_len) {
            bad = true;
            bad_reason = "invalid buffer offset";
            break;
          }
          bound_buf_idx[c.index] = bidx;
          bound_off[c.index] = c.offset;
        }
        break;
      }

      case KMTL_CMD_SET_BUFFER_OFFSET: {
        if (!in_comp || hdr.size < sizeof(struct kmtl_cmd_set_buffer_offset)) { bad = true; break; }
        struct kmtl_cmd_set_buffer_offset c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_BUFFER_SLOTS || bound_buf_idx[c.index] < 0 ||
            c.offset >= w->buffers[bound_buf_idx[c.index]].aligned_len) {
          bad = true;
          bad_reason = "invalid buffer offset";
          break;
        }
        bound_off[c.index] = c.offset;
        break;
      }

      case KMTL_CMD_SET_BYTES: {
        if (!in_comp || hdr.size < sizeof(struct kmtl_cmd_set_bytes)) { bad = true; break; }
        struct kmtl_cmd_set_bytes c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_BUFFER_SLOTS || c.length == 0 || c.length > KMTL_MAX_SET_BYTES ||
            sizeof(c) + c.length > hdr.size) {
          bad = true;
          break;
        }
        bound_buf_idx[c.index] = -1;
        bound_is_bytes[c.index] = true;
        bound_bytes_len[c.index] = c.length;
        uint64_t active_stage = 0;
        for (uint32_t s = 0; s < KMTL_MAX_BUFFER_SLOTS; s++) {
          if (!bound_is_bytes[s]) continue;
          active_stage = align_up(active_stage, w->staging_align) + bound_bytes_len[s];
        }
        if (active_stage > w->slot_staging_bytes) {
          bad = true;
          bad_reason = "staging buffer exhausted for setBytes";
        }
        break;
      }

      case KMTL_CMD_SET_TG_MEM: {
        if (!in_comp || hdr.size < sizeof(struct kmtl_cmd_set_tg_mem)) { bad = true; break; }
        struct kmtl_cmd_set_tg_mem c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_BUFFER_SLOTS || (c.length & 15u) != 0 ||
            c.length > w->props.limits.maxComputeSharedMemorySize) {
          bad = true;
          break;
        }
        uint64_t total_tg = 0;
        for (uint32_t ti = 0; ti < KMTL_MAX_BUFFER_SLOTS; ti++) {
          total_tg += (ti == c.index) ? c.length : tg_mem_lengths[ti];
        }
        if (total_tg > w->props.limits.maxComputeSharedMemorySize) { bad = true; break; }
        tg_mem_lengths[c.index] = c.length;
        break;
      }

      case KMTL_CMD_SET_COMPUTE_TEXTURE: {
        if (!in_comp || hdr.size < sizeof(struct kmtl_cmd_set_texture)) { bad = true; break; }
        struct kmtl_cmd_set_texture c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_TEXTURE_SLOTS) { bad = true; break; }
        if (c.tex_handle == 0) {
          if (c.index < KMTL_VK_MAX_GFX_TEXTURES) comp_tex_idx[c.index] = -1;
        } else {
          ptrdiff_t tidx = find_texture_idx(w, c.tex_handle, req->client_id);
          if (tidx < 0 || w->textures[tidx].backing->is_transient) {
            bad = true;
            bad_reason = (tidx < 0) ? "unknown texture handle" : "memoryless texture cannot be bound to compute";
            break;
          }
          if (c.index < KMTL_VK_MAX_GFX_TEXTURES) comp_tex_idx[c.index] = tidx;
        }
        break;
      }

      case KMTL_CMD_SET_COMPUTE_SAMPLER: {
        if (!in_comp || hdr.size < sizeof(struct kmtl_cmd_set_sampler)) { bad = true; break; }
        struct kmtl_cmd_set_sampler c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_SAMPLER_SLOTS) { bad = true; break; }
        if (c.sampler_handle == 0) {
          if (c.index < KMTL_VK_MAX_GFX_SAMPLERS) comp_samp_idx[c.index] = -1;
        } else {
          ptrdiff_t sidx = find_sampler_idx(w, c.sampler_handle, req->client_id);
          if (sidx < 0) { bad = true; bad_reason = "unknown sampler handle"; break; }
          if (c.index < KMTL_VK_MAX_GFX_SAMPLERS) comp_samp_idx[c.index] = sidx;
        }
        break;
      }

      case KMTL_CMD_DISPATCH_THREADGROUPS:
      case KMTL_CMD_DISPATCH_THREADS: {
        if (!in_comp || cur_pso_idx < 0 || hdr.size < sizeof(struct kmtl_cmd_dispatch)) { bad = true; break; }
        vk_pipeline_t *cur_pso = &w->pipelines[cur_pso_idx];
        struct kmtl_cmd_dispatch c;
        memcpy(&c, rec, sizeof(c));
        if (c.gx == 0 || c.gy == 0 || c.gz == 0 ||
            c.gx > UINT32_MAX || c.gy > UINT32_MAX || c.gz > UINT32_MAX ||
            !validate_tg_dims(w, cur_pso, c.tx, c.ty, c.tz)) {
          bad = true;
          bad_reason = "invalid dispatch dimensions";
          break;
        }
        uint64_t ngx = c.gx, ngy = c.gy, ngz = c.gz;
        if (hdr.op == KMTL_CMD_DISPATCH_THREADS) {
          ngx = (c.gx + c.tx - 1) / c.tx;
          ngy = (c.gy + c.ty - 1) / c.ty;
          ngz = (c.gz + c.tz - 1) / c.tz;
        }
        if (ngx > w->props.limits.maxComputeWorkGroupCount[0] ||
            ngy > w->props.limits.maxComputeWorkGroupCount[1] ||
            ngz > w->props.limits.maxComputeWorkGroupCount[2]) {
          bad = true;
          bad_reason = "dispatch workgroup count exceeds device limits";
          break;
        }
  #define VALIDATE_TOUCH_COMPUTE_BINDINGS(CPSO_)                                            \
    do {                                                                                    \
      const vk_pipeline_t *cp_ = (CPSO_);                                                   \
      for (uint32_t s_ = 0; s_ < KMTL_MAX_BUFFER_SLOTS && !bad; s_++) {                     \
        if (!((cp_->binding_mask | cp_->spv_info.buf_mask[0]) & (1u << s_))) continue;      \
        if (bound_is_bytes[s_]) continue;                                                   \
        if (bound_buf_idx[s_] >= 0) {                                                       \
          if ((!cp_->is_binary || s_ >= 16u) && (bound_off[s_] % w->staging_align) != 0) {  \
            bad = true;                                                                     \
            bad_reason = "unaligned buffer offset for non-AIR pipeline";                    \
            break;                                                                          \
          }                                                                                 \
          bool is_wr_ = (cp_->readonly_mask & (1u << s_)) == 0;                             \
          TOUCH_BUF_IDX((size_t)bound_buf_idx[s_], is_wr_);                                 \
        } else {                                                                            \
          bad = true;                                                                       \
          bad_reason = "missing buffer binding for compute kernel";                         \
          break;                                                                            \
        }                                                                                   \
      }                                                                                     \
      for (uint32_t bi_ = 0; bi_ < cp_->spv_info.num_bindings && !bad; bi_++) {             \
        const kido_spv_binding_t *bd_ = &cp_->spv_info.bindings[bi_];                     \
        if (bd_->set != 0u) continue;                                                       \
        if (bd_->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER ||                          \
            bd_->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER) {                          \
          if (bd_->binding >= KMTL_MAX_BUFFER_SLOTS) { bad = true; break; }                 \
          uint32_t s_ = bd_->binding;                                                       \
          if (bound_is_bytes[s_]) continue;                                                 \
          if (bound_buf_idx[s_] < 0) {                                                      \
            bad = true;                                                                     \
            bad_reason = "missing buffer binding for compute kernel";                       \
            break;                                                                          \
          }                                                                                 \
          uint64_t ralign_ = (bd_->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER)          \
                                 ? w->props.limits.minUniformBufferOffsetAlignment          \
                                 : w->staging_align;                                        \
          if (ralign_ > 1u &&                                                               \
              (!cp_->is_binary || bd_->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER ||    \
               s_ >= 16u) &&                                                                \
              (bound_off[s_] % ralign_) != 0) {                                             \
            bad = true;                                                                     \
            bad_reason = "unaligned buffer offset for compute kernel";                      \
            break;                                                                          \
          }                                                                                 \
          bool is_wr_ = !bd_->readonly || ((cp_->readonly_mask & (1u << s_)) == 0u);        \
          TOUCH_BUF_IDX((size_t)bound_buf_idx[s_], is_wr_);                                 \
        } else if (bd_->desc_type == VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE ||                    \
                   bd_->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE) {                    \
          if (bd_->binding < KMTL_VK_TEX_BINDING_BASE ||                                    \
              bd_->binding >= KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {        \
            bad = true; break;                                                              \
          }                                                                                 \
          uint32_t tslot_ = bd_->binding - KMTL_VK_TEX_BINDING_BASE;                        \
          if (comp_tex_idx[tslot_] < 0) {                                                   \
            bad = true;                                                                     \
            bad_reason = "missing texture binding for compute kernel";                      \
            break;                                                                          \
          }                                                                                 \
          TOUCH_TEX_IDX((size_t)comp_tex_idx[tslot_]);                                      \
        } else if (bd_->desc_type == VK_DESCRIPTOR_TYPE_SAMPLER) {                          \
          if (bd_->binding < KMTL_VK_SAMP_BINDING_BASE ||                                   \
              bd_->binding >= KMTL_VK_SAMP_BINDING_BASE + KMTL_VK_MAX_GFX_SAMPLERS) {       \
            bad = true; break;                                                              \
          }                                                                                 \
          uint32_t sslot_ = bd_->binding - KMTL_VK_SAMP_BINDING_BASE;                       \
          if (comp_samp_idx[sslot_] < 0) {                                                  \
            bad = true;                                                                     \
            bad_reason = "missing sampler binding for compute kernel";                      \
            break;                                                                          \
          }                                                                                 \
          TOUCH_SAMP_IDX((size_t)comp_samp_idx[sslot_]);                                    \
        } else if (bd_->desc_type == VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER) {           \
          if (bd_->binding < KMTL_VK_TEX_BINDING_BASE ||                                    \
              bd_->binding >= KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {        \
            bad = true; break;                                                              \
          }                                                                                 \
          uint32_t tslot_ = bd_->binding - KMTL_VK_TEX_BINDING_BASE;                        \
          if (tslot_ >= KMTL_VK_MAX_GFX_SAMPLERS ||                                         \
              comp_tex_idx[tslot_] < 0 || comp_samp_idx[tslot_] < 0) {                      \
            bad = true;                                                                     \
            bad_reason = "missing combined texture/sampler binding for compute kernel";     \
            break;                                                                          \
          }                                                                                 \
          TOUCH_TEX_IDX((size_t)comp_tex_idx[tslot_]);                                      \
          TOUCH_SAMP_IDX((size_t)comp_samp_idx[tslot_]);                                    \
        } else if (bd_->desc_type == VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR) {       \
          if (!w->has_raytracing || bd_->binding >= KMTL_MAX_BUFFER_SLOTS ||                \
              comp_accel_idx[bd_->binding] < 0) {                                           \
            bad = true;                                                                     \
            bad_reason = "missing acceleration structure binding for compute kernel";       \
            break;                                                                          \
          }                                                                                 \
          TOUCH_AS_IDX((size_t)comp_accel_idx[bd_->binding]);                               \
        }                                                                                   \
      }                                                                                     \
      for (uint32_t t_ = 0; t_ < KMTL_VK_MAX_GFX_TEXTURES && !bad; t_++) {                  \
        if (!(cp_->spv_info.tex_mask[0] & (1u << t_))) continue;                            \
        if (comp_tex_idx[t_] < 0) {                                                         \
          bad = true;                                                                       \
          bad_reason = "missing texture binding for compute kernel";                        \
          break;                                                                            \
        }                                                                                   \
        TOUCH_TEX_IDX((size_t)comp_tex_idx[t_]);                                            \
      }                                                                                     \
      for (uint32_t s_ = 0; s_ < KMTL_VK_MAX_GFX_SAMPLERS && !bad; s_++) {                  \
        if (!(cp_->spv_info.samp_mask[0] & (1u << s_))) continue;                           \
        if (comp_samp_idx[s_] < 0) {                                                        \
          bad = true;                                                                       \
          bad_reason = "missing sampler binding for compute kernel";                        \
          break;                                                                            \
        }                                                                                   \
        TOUCH_SAMP_IDX((size_t)comp_samp_idx[s_]);                                          \
      }                                                                                     \
      if (!bad && cp_->immediate_size > 0u) {                                               \
        uint32_t s_ = cp_->immediate_slot;                                                  \
        if (s_ >= KMTL_MAX_BUFFER_SLOTS) {                                                  \
          bad = true;                                                                       \
          bad_reason = "invalid compute immediate slot";                                    \
        } else if (bound_is_bytes[s_]) {                                                    \
          if (bound_bytes_len[s_] == 0u) {                                                  \
            bad = true;                                                                     \
            bad_reason = "empty setBytes payload for immediate push constant";              \
          }                                                                                 \
        } else if (bound_buf_idx[s_] >= 0) {                                                \
          vk_buffer_t *ib_ = &w->buffers[bound_buf_idx[s_]];                                \
          bool written_now_ = (ib_->last_touch_gen == touch_gen &&                          \
                               slot->touched_written[ib_->last_touch_pos]);                 \
          if (!buf_cpu_read_ptr(w, ib_) || ib_->gpu_dirty || ib_->inflight_write_refs > 0 ||\
              written_now_ || bound_off[s_] >= ib_->aligned_len ||                          \
              (ib_->aligned_len - bound_off[s_]) < (uint64_t)cp_->immediate_size) {         \
            bad = true;                                                                     \
            bad_reason = "immediate push constant slot requires coherent buffer or setBytes";\
          } else {                                                                          \
            TOUCH_BUF_IDX((size_t)bound_buf_idx[s_], false);                                \
          }                                                                                 \
        } else {                                                                            \
          bad = true;                                                                       \
          bad_reason = "missing buffer binding for compute immediate push constant";        \
        }                                                                                   \
      }                                                                                     \
    } while (0)

        TOUCH_PSO_IDX((size_t)cur_pso_idx);
        if (bad) break;
        VALIDATE_TOUCH_COMPUTE_BINDINGS(cur_pso);
        break;
      }

      case KMTL_CMD_DISPATCH_INDIRECT: {
        if (!in_comp || cur_pso_idx < 0 || hdr.size < sizeof(struct kmtl_cmd_dispatch_indirect)) { bad = true; break; }
        vk_pipeline_t *cur_pso = &w->pipelines[cur_pso_idx];
        struct kmtl_cmd_dispatch_indirect c;
        memcpy(&c, rec, sizeof(c));
        ptrdiff_t ibidx = find_buffer_idx(w, c.buf_handle, req->client_id);
        if (ibidx < 0 || (c.offset & 3ULL) != 0 || c.offset > w->buffers[ibidx].aligned_len ||
            w->buffers[ibidx].aligned_len - c.offset < 12 ||
            !validate_tg_dims(w, cur_pso, c.tx, c.ty, c.tz)) {
          bad = true;
          break;
        }
        TOUCH_BUF_IDX((size_t)ibidx, false);
        TOUCH_PSO_IDX((size_t)cur_pso_idx);
        if (bad) break;
        VALIDATE_TOUCH_COMPUTE_BINDINGS(cur_pso);
        break;
      }

      case KMTL_CMD_MEMORY_BARRIER: {
        if (!in_comp || hdr.size < sizeof(struct kmtl_cmd_barrier)) { bad = true; break; }
        struct kmtl_cmd_barrier c;
        memcpy(&c, rec, sizeof(c));
        if (c.scope == 0 || (c.scope & ~3u) != 0) { bad = true; break; }
        break;
      }

      case KMTL_CMD_BLIT_COPY_BUFFER: {
        if (!in_blit || hdr.size < sizeof(struct kmtl_cmd_blit_copy)) { bad = true; break; }
        struct kmtl_cmd_blit_copy c;
        memcpy(&c, rec, sizeof(c));
        ptrdiff_t sidx = find_buffer_idx(w, c.src_handle, req->client_id);
        ptrdiff_t didx = find_buffer_idx(w, c.dst_handle, req->client_id);
        if (sidx < 0 || didx < 0 ||
            c.src_offset > w->buffers[sidx].aligned_len || c.dst_offset > w->buffers[didx].aligned_len ||
            c.size > w->buffers[sidx].aligned_len - c.src_offset ||
            c.size > w->buffers[didx].aligned_len - c.dst_offset) {
          bad = true;
          break;
        }
        if (c.size > 0) {
          TOUCH_BUF_IDX((size_t)sidx, false);
          TOUCH_BUF_IDX((size_t)didx, true);
        }
        break;
      }

      case KMTL_CMD_BLIT_FILL_BUFFER: {
        if (!in_blit || hdr.size < sizeof(struct kmtl_cmd_blit_fill)) { bad = true; break; }
        struct kmtl_cmd_blit_fill c;
        memcpy(&c, rec, sizeof(c));
        ptrdiff_t didx = find_buffer_idx(w, c.dst_handle, req->client_id);
        if (didx < 0 || c.offset > w->buffers[didx].aligned_len || c.size > w->buffers[didx].aligned_len - c.offset) {
          bad = true;
          break;
        }
        if (c.size > 0) {
          TOUCH_BUF_IDX((size_t)didx, true);
        }
        break;
      }

      case KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE:
      case KMTL_CMD_BLIT_COPY_TEXTURE_TO_BUFFER: {
        if (!in_blit || hdr.size < sizeof(struct kmtl_cmd_blit_buf_tex)) { bad = true; break; }
        struct kmtl_cmd_blit_buf_tex c;
        memcpy(&c, rec, sizeof(c));
        ptrdiff_t bidx = find_buffer_idx(w, c.buf_handle, req->client_id);
        ptrdiff_t tidx = find_texture_idx(w, c.tex_handle, req->client_id);
        if (bidx < 0 || tidx < 0 ||
            w->textures[tidx].backing->is_transient ||
            !validate_blit_buf_tex_cmd(&w->buffers[bidx], &w->textures[tidx], &c, NULL, NULL)) {
          bad = true;
          bad_reason = "invalid buffer-texture blit parameters";
          break;
        }
        if (hdr.op == KMTL_CMD_BLIT_COPY_TEXTURE_TO_BUFFER &&
            w->textures[tidx].sw_bc_mtl_fmt != 0u) {
          bad = true;
          bad_status = KMTL_ERR_UNSUPP;
          bad_reason = "copyTextureToBuffer unsupported on software-decoded BC texture";
          break;
        }
        TOUCH_BUF_IDX((size_t)bidx, hdr.op == KMTL_CMD_BLIT_COPY_TEXTURE_TO_BUFFER);
        TOUCH_TEX_IDX((size_t)tidx);
        break;
      }

      case KMTL_CMD_BLIT_COPY_TEXTURE_TO_TEXTURE: {
        if (!in_blit || hdr.size < sizeof(struct kmtl_cmd_blit_tex_tex)) { bad = true; break; }
        struct kmtl_cmd_blit_tex_tex c;
        memcpy(&c, rec, sizeof(c));
        ptrdiff_t sidx = find_texture_idx(w, c.src_handle, req->client_id);
        ptrdiff_t didx = find_texture_idx(w, c.dst_handle, req->client_id);
        if (sidx < 0 || didx < 0 || c.w == 0 || c.h == 0 || c.d == 0 ||
            w->textures[sidx].backing->is_transient || w->textures[didx].backing->is_transient) {
          bad = true;
          break;
        }
        const vk_texture_t *st = &w->textures[sidx];
        const vk_texture_t *dt = &w->textures[didx];
        kido_vk_pixfmt_t st_log = st->pixfmt;
        kido_vk_pixfmt_t dt_log = dt->pixfmt;
        if ((st->sw_bc_mtl_fmt != 0u) != (dt->sw_bc_mtl_fmt != 0u)) {
          bad = true;
          bad_reason = "incompatible compressed/uncompressed texture-to-texture copy";
          break;
        }
        if (st->sw_bc_mtl_fmt != 0u) {
          if (!kido_vk_map_pixel_format(st->sw_bc_mtl_fmt, false, &st_log) ||
              !kido_vk_map_pixel_format(dt->sw_bc_mtl_fmt, false, &dt_log) ||
              st->pixfmt.block_bytes != dt->pixfmt.block_bytes) {
            bad = true;
            bad_reason = "incompatible software-BC texture-to-texture copy format";
            break;
          }
        }
        if (st->sample_count != dt->sample_count ||
            st_log.aspect_mask != dt_log.aspect_mask ||
            st_log.block_bytes != dt_log.block_bytes ||
            st_log.block_w != dt_log.block_w ||
            st_log.block_h != dt_log.block_h ||
            ((st_log.is_depth || st_log.is_stencil) &&
             st_log.vk_format != dt_log.vk_format) ||
            (c.src_x % st_log.block_w) != 0u || (c.src_y % st_log.block_h) != 0u ||
            (c.dst_x % dt_log.block_w) != 0u || (c.dst_y % dt_log.block_h) != 0u ||
            c.src_level >= st->mip_levels || c.src_slice >= st->total_slices ||
            c.dst_level >= dt->mip_levels || c.dst_slice >= dt->total_slices) {
          bad = true;
          bad_reason = "incompatible texture-to-texture copy format or alignment";
          break;
        }
        uint32_t sw = st->width >> c.src_level, sh = st->height >> c.src_level, sd = st->depth >> c.src_level;
        uint32_t dw = dt->width >> c.dst_level, dh = dt->height >> c.dst_level, dd = dt->depth >> c.dst_level;
        if (!sw) sw = 1;
        if (!sh) sh = 1;
        if (!sd) sd = 1;
        if (!dw) dw = 1;
        if (!dh) dh = 1;
        if (!dd) dd = 1;
        if (c.src_x > sw || c.w > sw - c.src_x || c.src_y > sh || c.h > sh - c.src_y ||
            c.src_z > sd || c.d > sd - c.src_z || c.dst_x > dw || c.w > dw - c.dst_x ||
            c.dst_y > dh || c.h > dh - c.dst_y || c.dst_z > dd || c.d > dd - c.dst_z) {
          bad = true;
          bad_reason = "texture-to-texture copy out of bounds";
          break;
        }
        if ((st_log.block_w > 1u || st_log.block_h > 1u) &&
            (((uint64_t)c.src_x + c.w < sw && (c.w % st_log.block_w) != 0u) ||
             ((uint64_t)c.src_y + c.h < sh && (c.h % st_log.block_h) != 0u) ||
             ((uint64_t)c.dst_x + c.w < dw && (c.w % dt_log.block_w) != 0u) ||
             ((uint64_t)c.dst_y + c.h < dh && (c.h % dt_log.block_h) != 0u))) {
          bad = true;
          bad_reason = "unaligned compressed texture-to-texture copy extent";
          break;
        }
        TOUCH_TEX_IDX((size_t)sidx);
        TOUCH_TEX_IDX((size_t)didx);
        break;
      }

      case KMTL_CMD_BLIT_GENERATE_MIPMAPS: {
        if (!in_blit || hdr.size < sizeof(struct kmtl_cmd_blit_gen_mipmaps)) { bad = true; break; }
        struct kmtl_cmd_blit_gen_mipmaps c;
        memcpy(&c, rec, sizeof(c));
        ptrdiff_t tidx = find_texture_idx(w, c.tex_handle, req->client_id);
        if (tidx < 0 || w->textures[tidx].backing->is_transient ||
            w->textures[tidx].sample_count > 1u ||
            w->textures[tidx].pixfmt.is_compressed ||
            w->textures[tidx].sw_bc_mtl_fmt != 0u ||
            w->textures[tidx].pixfmt.is_depth ||
            w->textures[tidx].pixfmt.is_stencil) {
          bad = true;
          bad_reason = "invalid texture for generateMipmaps";
          break;
        }
        TOUCH_TEX_IDX((size_t)tidx);
        break;
      }

      case KMTL_CMD_BEGIN_RENDER_PASS: {
        if (in_comp || in_blit || in_render || hdr.size < sizeof(struct kmtl_cmd_begin_render_pass)) {
          bad = true;
          break;
        }
        struct kmtl_cmd_begin_render_pass rp;
        memcpy(&rp, rec, sizeof(rp));
        if (rp.color_count > KMTL_MAX_COLOR_ATTACHMENTS) { bad = true; break; }
        size_t need = sizeof(rp) + (size_t)rp.color_count * sizeof(struct kmtl_rp_color_attach);
        if (hdr.size < need) { bad = true; break; }
        uint32_t rt_w = rp.rt_width, rt_h = rp.rt_height;
        uint32_t rp_layers = (rp.rt_array_length > 1u) ? rp.rt_array_length : 1u;
        if (rp_layers > 1u && w->props.limits.maxFramebufferLayers > 0u &&
            rp_layers > w->props.limits.maxFramebufferLayers) {
          bad = true;
          bad_reason = "render pass rt_array_length exceeds maxFramebufferLayers";
          break;
        }
        uint32_t rp_samples = 0u;
        uint32_t pass_color_mask = 0u;
        const uint8_t *ca_ptr = rec + sizeof(rp);
        for (uint32_t i = 0; i < rp.color_count && !bad; i++) {
          struct kmtl_rp_color_attach ca;
          memcpy(&ca, ca_ptr + (size_t)i * sizeof(ca), sizeof(ca));
          if (ca.tex_handle == 0) continue;
          pass_color_mask |= (1u << i);
          VkAttachmentLoadOp lop;
          VkAttachmentStoreOp sop;
          bool res = false;
          if (!kido_vk_map_load_op(ca.load_action, &lop) || !kido_vk_map_store_op(ca.store_action, &sop, &res)) {
            bad = true;
            break;
          }
          ptrdiff_t tidx = find_texture_idx(w, ca.tex_handle, req->client_id);
          if (tidx < 0) { bad = true; bad_reason = "unknown color attachment texture"; break; }
          const vk_texture_t *t = &w->textures[tidx];
          if (!t->backing || t->pixfmt.is_depth || t->pixfmt.is_stencil || t->pixfmt.is_compressed ||
              t->pixfmt.is_ycbcr_2p || t->sw_bc_mtl_fmt != 0u ||
              !kido_vk_validate_attachment_coords(t->mtl_texture_type, t->mip_levels, t->total_slices,
                                                    t->depth, t->base_level, t->base_slice,
                                                    t->backing->mip_levels, t->backing->array_layers,
                                                    t->backing->depth, ca.level, ca.slice, ca.depth_plane,
                                                    NULL, NULL)) {
            bad = true;
            bad_reason = "invalid color attachment";
            break;
          }
          if (rp_layers > 1u) {
            if (t->mtl_texture_type == 7u) {
              uint32_t md = (ca.level < 32u) ? (t->depth >> ca.level) : 0u;
              if (!md) md = 1u;
              if (rp_layers > md - ca.depth_plane) {
                bad = true;
                bad_reason = "color 3D attachment depth smaller than rt_array_length";
                break;
              }
            } else if (rp_layers > t->total_slices - ca.slice) {
              bad = true;
              bad_reason = "color attachment layers smaller than rt_array_length";
              break;
            }
          }
          if (rp_samples == 0u) rp_samples = t->sample_count;
          else if (rp_samples != t->sample_count) {
            bad = true;
            bad_reason = "mismatched render pass attachment sample counts";
            break;
          }
          uint32_t mw = t->width >> ca.level; if (!mw) mw = 1;
          uint32_t mh = t->height >> ca.level; if (!mh) mh = 1;
          if (rt_w == 0) rt_w = mw;
          if (rt_h == 0) rt_h = mh;
          if (rt_w > mw || rt_h > mh) { bad = true; bad_reason = "render area exceeds color attachment"; break; }
          TOUCH_TEX_IDX((size_t)tidx);
          if (ca.resolve_tex_handle != 0) {
            ptrdiff_t rtidx = find_texture_idx(w, ca.resolve_tex_handle, req->client_id);
            if (rtidx < 0 || !w->textures[rtidx].backing ||
                !kido_vk_validate_attachment_coords(
                    w->textures[rtidx].mtl_texture_type, w->textures[rtidx].mip_levels,
                    w->textures[rtidx].total_slices, w->textures[rtidx].depth,
                    w->textures[rtidx].base_level, w->textures[rtidx].base_slice,
                    w->textures[rtidx].backing->mip_levels, w->textures[rtidx].backing->array_layers,
                    w->textures[rtidx].backing->depth, ca.resolve_level, ca.resolve_slice,
                    ca.resolve_depth_plane, NULL, NULL)) {
              bad = true;
              bad_reason = "invalid color resolve texture";
              break;
            }
            if (res && t->sample_count > 1u) {
              const vk_texture_t *rt = &w->textures[rtidx];
              uint32_t rmw = rt->width >> ca.resolve_level; if (!rmw) rmw = 1;
              uint32_t rmh = rt->height >> ca.resolve_level; if (!rmh) rmh = 1;
              if (rt->sample_count != 1u || rt->pixfmt.vk_format != t->pixfmt.vk_format ||
                  rt_w > rmw || rt_h > rmh) {
                bad = true;
                bad_reason = "incompatible color resolve attachment";
                break;
              }
            }
            TOUCH_TEX_IDX((size_t)rtidx);
          }
        }
        if (!bad && rp.depth.tex_handle != 0) {
          VkAttachmentLoadOp lop;
          VkAttachmentStoreOp sop;
          bool res = false;
          if (!kido_vk_map_load_op(rp.depth.load_action, &lop) ||
              !kido_vk_map_store_op(rp.depth.store_action, &sop, &res) || rp.depth.resolve_filter > 2u) {
            bad = true;
          } else {
            ptrdiff_t tidx = find_texture_idx(w, rp.depth.tex_handle, req->client_id);
            if (tidx < 0 || !w->textures[tidx].backing || !w->textures[tidx].pixfmt.is_depth ||
                !kido_vk_validate_attachment_coords(
                    w->textures[tidx].mtl_texture_type, w->textures[tidx].mip_levels,
                    w->textures[tidx].total_slices, w->textures[tidx].depth,
                    w->textures[tidx].base_level, w->textures[tidx].base_slice,
                    w->textures[tidx].backing->mip_levels, w->textures[tidx].backing->array_layers,
                    w->textures[tidx].backing->depth, rp.depth.level, rp.depth.slice,
                    rp.depth.depth_plane, NULL, NULL)) {
              bad = true;
              bad_reason = "invalid depth attachment";
            } else {
              const vk_texture_t *dt = &w->textures[tidx];
              if (rp_samples == 0u) rp_samples = dt->sample_count;
              else if (rp_samples != dt->sample_count) {
                bad = true;
                bad_reason = "mismatched render pass attachment sample counts";
              }
              uint32_t mw = dt->width >> rp.depth.level; if (!mw) mw = 1;
              uint32_t mh = dt->height >> rp.depth.level; if (!mh) mh = 1;
              if (rt_w == 0) rt_w = mw;
              if (rt_h == 0) rt_h = mh;
              if (!bad && (rt_w > mw || rt_h > mh)) {
                bad = true;
                bad_reason = "render area exceeds depth attachment";
              }
              if (!bad) TOUCH_TEX_IDX((size_t)tidx);
            }
          }
          if (!bad && rp.depth.resolve_tex_handle != 0) {
            ptrdiff_t rtidx = find_texture_idx(w, rp.depth.resolve_tex_handle, req->client_id);
            ptrdiff_t dtidx = find_texture_idx(w, rp.depth.tex_handle, req->client_id);
            if (rtidx < 0 || dtidx < 0 || !w->textures[rtidx].backing ||
                !kido_vk_validate_attachment_coords(
                    w->textures[rtidx].mtl_texture_type, w->textures[rtidx].mip_levels,
                    w->textures[rtidx].total_slices, w->textures[rtidx].depth,
                    w->textures[rtidx].base_level, w->textures[rtidx].base_slice,
                    w->textures[rtidx].backing->mip_levels, w->textures[rtidx].backing->array_layers,
                    w->textures[rtidx].backing->depth, rp.depth.resolve_level, rp.depth.resolve_slice,
                    rp.depth.resolve_depth_plane, NULL, NULL)) {
              bad = true;
            } else if (res && w->textures[dtidx].sample_count > 1u) {
              const vk_texture_t *rt = &w->textures[rtidx];
              uint32_t rmw = rt->width >> rp.depth.resolve_level; if (!rmw) rmw = 1;
              uint32_t rmh = rt->height >> rp.depth.resolve_level; if (!rmh) rmh = 1;
              if (rt->sample_count != 1u || rt->pixfmt.vk_format != w->textures[dtidx].pixfmt.vk_format ||
                  rt_w > rmw || rt_h > rmh) {
                bad = true;
                bad_reason = "incompatible depth resolve attachment";
              } else {
                TOUCH_TEX_IDX((size_t)rtidx);
              }
            } else {
              TOUCH_TEX_IDX((size_t)rtidx);
            }
          }
        }
        if (!bad && rp.stencil.tex_handle != 0) {
          VkAttachmentLoadOp lop;
          VkAttachmentStoreOp sop;
          bool res = false;
          if (!kido_vk_map_load_op(rp.stencil.load_action, &lop) ||
              !kido_vk_map_store_op(rp.stencil.store_action, &sop, &res) || rp.stencil.resolve_filter > 1u) {
            bad = true;
          } else {
            ptrdiff_t tidx = find_texture_idx(w, rp.stencil.tex_handle, req->client_id);
            if (tidx < 0 || !w->textures[tidx].backing || !w->textures[tidx].pixfmt.is_stencil ||
                !kido_vk_validate_attachment_coords(
                    w->textures[tidx].mtl_texture_type, w->textures[tidx].mip_levels,
                    w->textures[tidx].total_slices, w->textures[tidx].depth,
                    w->textures[tidx].base_level, w->textures[tidx].base_slice,
                    w->textures[tidx].backing->mip_levels, w->textures[tidx].backing->array_layers,
                    w->textures[tidx].backing->depth, rp.stencil.level, rp.stencil.slice,
                    rp.stencil.depth_plane, NULL, NULL)) {
              bad = true;
              bad_reason = "invalid stencil attachment";
            } else {
              const vk_texture_t *st = &w->textures[tidx];
              if (rp_samples == 0u) rp_samples = st->sample_count;
              else if (rp_samples != st->sample_count) {
                bad = true;
                bad_reason = "mismatched render pass attachment sample counts";
              }
              uint32_t mw = st->width >> rp.stencil.level; if (!mw) mw = 1;
              uint32_t mh = st->height >> rp.stencil.level; if (!mh) mh = 1;
              if (rt_w == 0) rt_w = mw;
              if (rt_h == 0) rt_h = mh;
              if (!bad && (rt_w > mw || rt_h > mh)) {
                bad = true;
                bad_reason = "render area exceeds stencil attachment";
              }
              if (!bad) TOUCH_TEX_IDX((size_t)tidx);
            }
          }
          if (!bad && rp.stencil.resolve_tex_handle != 0) {
            ptrdiff_t rtidx = find_texture_idx(w, rp.stencil.resolve_tex_handle, req->client_id);
            ptrdiff_t stidx = find_texture_idx(w, rp.stencil.tex_handle, req->client_id);
            if (rtidx < 0 || stidx < 0 || !w->textures[rtidx].backing ||
                !kido_vk_validate_attachment_coords(
                    w->textures[rtidx].mtl_texture_type, w->textures[rtidx].mip_levels,
                    w->textures[rtidx].total_slices, w->textures[rtidx].depth,
                    w->textures[rtidx].base_level, w->textures[rtidx].base_slice,
                    w->textures[rtidx].backing->mip_levels, w->textures[rtidx].backing->array_layers,
                    w->textures[rtidx].backing->depth, rp.stencil.resolve_level, rp.stencil.resolve_slice,
                    rp.stencil.resolve_depth_plane, NULL, NULL)) {
              bad = true;
            } else if (res && w->textures[stidx].sample_count > 1u) {
              const vk_texture_t *rt = &w->textures[rtidx];
              uint32_t rmw = rt->width >> rp.stencil.resolve_level; if (!rmw) rmw = 1;
              uint32_t rmh = rt->height >> rp.stencil.resolve_level; if (!rmh) rmh = 1;
              if (rt->sample_count != 1u || rt->pixfmt.vk_format != w->textures[stidx].pixfmt.vk_format ||
                  rt_w > rmw || rt_h > rmh) {
                bad = true;
                bad_reason = "incompatible stencil resolve attachment";
              } else {
                TOUCH_TEX_IDX((size_t)rtidx);
              }
            } else {
              TOUCH_TEX_IDX((size_t)rtidx);
            }
          }
        }
        if (!bad && (rt_w == 0 || rt_h == 0)) {
          bad = true;
          bad_reason = "render pass has zero dimensions";
        }
        if (!bad) {
          in_render = true;
          rp_color_att_mask = pass_color_mask;
          rp_occ_queries = 0u;
          rp_stage_cursor = 0ULL;
          cur_rpso_idx = -1;
          memset(r_buf_off, 0, sizeof(r_buf_off));
          memset(r_is_bytes, 0, sizeof(r_is_bytes));
          memset(r_bytes_len, 0, sizeof(r_bytes_len));
          for (uint32_t st = 0; st < 2u; st++) {
            for (uint32_t i = 0; i < KMTL_MAX_BUFFER_SLOTS; i++) r_buf_idx[st][i] = -1;
            for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_TEXTURES; i++) r_tex_idx[st][i] = -1;
            for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_SAMPLERS; i++) r_samp_idx[st][i] = -1;
          }
        }
        break;
      }

      case KMTL_CMD_SET_RENDER_PIPELINE: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_state)) { bad = true; break; }
        struct kmtl_cmd_set_state c;
        memcpy(&c, rec, sizeof(c));
        ptrdiff_t ridx = find_render_pipeline_idx(w, c.state_handle, req->client_id);
        if (ridx < 0) { bad = true; bad_reason = "unknown render pipeline handle"; break; }
        cur_rpso_idx = ridx;
        TOUCH_RPSO_IDX((size_t)ridx);
        break;
      }

      case KMTL_CMD_SET_VIEWPORT: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_viewport)) { bad = true; break; }
        break;
      }

      case KMTL_CMD_SET_VIEWPORTS: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_viewports)) { bad = true; break; }
        struct kmtl_cmd_set_viewports c;
        memcpy(&c, rec, sizeof(c));
        if (c.count == 0 || c.count > KMTL_MAX_VIEWPORTS ||
            hdr.size < sizeof(c) + (size_t)c.count * sizeof(struct kmtl_viewport_data)) {
          bad = true;
        }
        break;
      }

      case KMTL_CMD_SET_SCISSOR_RECT: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_scissor)) { bad = true; break; }
        break;
      }

      case KMTL_CMD_SET_SCISSOR_RECTS: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_scissors)) { bad = true; break; }
        struct kmtl_cmd_set_scissors c;
        memcpy(&c, rec, sizeof(c));
        if (c.count == 0 || c.count > KMTL_MAX_SCISSORS ||
            hdr.size < sizeof(c) + (size_t)c.count * sizeof(struct kmtl_scissor_data)) {
          bad = true;
        }
        break;
      }

      case KMTL_CMD_SET_CULL_MODE:
      case KMTL_CMD_SET_FRONT_FACING_WINDING:
      case KMTL_CMD_SET_TRIANGLE_FILL_MODE:
      case KMTL_CMD_SET_DEPTH_CLIP_MODE:
      case KMTL_CMD_SET_STENCIL_REF: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_u32)) { bad = true; break; }
        struct kmtl_cmd_set_u32 c;
        memcpy(&c, rec, sizeof(c));
        if (hdr.op == KMTL_CMD_SET_CULL_MODE && c.value > 2u) bad = true;
        if (hdr.op == KMTL_CMD_SET_FRONT_FACING_WINDING && c.value > 1u) bad = true;
        if (hdr.op == KMTL_CMD_SET_TRIANGLE_FILL_MODE && c.value > 1u) bad = true;
        if (hdr.op == KMTL_CMD_SET_DEPTH_CLIP_MODE && c.value > 1u) bad = true;
        break;
      }

      case KMTL_CMD_SET_DEPTH_STENCIL_STATE: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_state)) { bad = true; break; }
        struct kmtl_cmd_set_state c;
        memcpy(&c, rec, sizeof(c));
        if (c.state_handle != 0 && !find_depth_stencil(w, c.state_handle, req->client_id)) {
          bad = true;
          bad_reason = "unknown depth-stencil handle";
        }
        break;
      }

      case KMTL_CMD_SET_DEPTH_BIAS: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_depth_bias)) { bad = true; break; }
        break;
      }

      case KMTL_CMD_SET_BLEND_COLOR: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_blend_color)) { bad = true; break; }
        break;
      }

      case KMTL_CMD_SET_VISIBILITY_RESULT_MODE: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_visibility_mode)) { bad = true; break; }
        struct kmtl_cmd_set_visibility_mode c;
        memcpy(&c, rec, sizeof(c));
        if (c.mode > KMTL_VISIBILITY_MODE_COUNTING) {
          bad = true;
          bad_reason = "invalid visibility result mode";
          break;
        }
        if (c.mode != KMTL_VISIBILITY_MODE_DISABLED) {
          if (rp_occ_queries >= KMTL_OCC_QUERY_CAP) {
            bad = true;
            bad_reason = "occlusion query count exceeds per-pass limit";
            break;
          }
          ptrdiff_t bidx = find_buffer_idx(w, c.buf_handle, req->client_id);
          if (bidx < 0 || (c.offset & 7ULL) != 0ULL ||
              c.offset > w->buffers[bidx].aligned_len ||
              w->buffers[bidx].aligned_len - c.offset < 8ULL) {
            bad = true;
            bad_reason = "invalid visibility result buffer or offset";
            break;
          }
          TOUCH_BUF_IDX((size_t)bidx, true);
          rp_occ_queries++;
        }
        break;
      }

      case KMTL_CMD_SET_VERTEX_BUFFER:
      case KMTL_CMD_SET_FRAGMENT_BUFFER: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_buffer)) { bad = true; break; }
        uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_BUFFER) ? 1u : 0u;
        struct kmtl_cmd_set_buffer c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_BUFFER_SLOTS) { bad = true; break; }
        r_is_bytes[st][c.index] = false;
        r_bytes_len[st][c.index] = 0;
        if (c.buf_handle == 0) {
          r_buf_idx[st][c.index] = -1;
          r_buf_off[st][c.index] = 0;
        } else {
          ptrdiff_t bidx = find_buffer_idx(w, c.buf_handle, req->client_id);
          if (bidx < 0 || c.offset >= w->buffers[bidx].aligned_len) {
            bad = true;
            bad_reason = "invalid render buffer offset";
            break;
          }
          r_buf_idx[st][c.index] = bidx;
          r_buf_off[st][c.index] = c.offset;
        }
        break;
      }

      case KMTL_CMD_SET_VERTEX_BUFFER_OFFSET:
      case KMTL_CMD_SET_FRAGMENT_BUFFER_OFFSET: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_buffer_offset)) { bad = true; break; }
        uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_BUFFER_OFFSET) ? 1u : 0u;
        struct kmtl_cmd_set_buffer_offset c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_BUFFER_SLOTS || r_buf_idx[st][c.index] < 0 ||
            c.offset >= w->buffers[r_buf_idx[st][c.index]].aligned_len) {
          bad = true;
          bad_reason = "invalid render buffer offset";
          break;
        }
        r_buf_off[st][c.index] = c.offset;
        break;
      }

      case KMTL_CMD_SET_VERTEX_BYTES:
      case KMTL_CMD_SET_FRAGMENT_BYTES: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_bytes)) { bad = true; break; }
        uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_BYTES) ? 1u : 0u;
        struct kmtl_cmd_set_bytes c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_BUFFER_SLOTS || c.length == 0 || c.length > KMTL_MAX_SET_BYTES ||
            sizeof(c) + c.length > hdr.size) {
          bad = true;
          break;
        }
        r_buf_idx[st][c.index] = -1;
        r_is_bytes[st][c.index] = true;
        r_bytes_len[st][c.index] = c.length;
        uint64_t next_off = align_up(rp_stage_cursor, g_bytes_align);
        if ((rp_stage_cursor > 0ULL && next_off == 0ULL) ||
            c.length > w->slot_staging_bytes ||
            next_off > w->slot_staging_bytes - c.length) {
          bad = true;
          bad_reason = "staging buffer exhausted for render setBytes";
        } else {
          rp_stage_cursor = next_off + c.length;
        }
        break;
      }

      case KMTL_CMD_SET_VERTEX_TEXTURE:
      case KMTL_CMD_SET_FRAGMENT_TEXTURE: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_texture)) { bad = true; break; }
        uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_TEXTURE) ? 1u : 0u;
        struct kmtl_cmd_set_texture c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_TEXTURE_SLOTS) { bad = true; break; }
        if (c.tex_handle == 0) {
          if (c.index < KMTL_VK_MAX_GFX_TEXTURES) r_tex_idx[st][c.index] = -1;
        } else {
          ptrdiff_t tidx = find_texture_idx(w, c.tex_handle, req->client_id);
          if (tidx < 0 || w->textures[tidx].backing->is_transient) {
            bad = true;
            bad_reason = (tidx < 0) ? "unknown texture handle" : "memoryless texture cannot be sampled";
            break;
          }
          if (c.index < KMTL_VK_MAX_GFX_TEXTURES) {
            r_tex_idx[st][c.index] = tidx;
            /* Pin render-pass texture for pre-pass layout barrier lookahead lifetime. */
            TOUCH_TEX_IDX((size_t)tidx);
          }
        }
        break;
      }

      case KMTL_CMD_SET_VERTEX_SAMPLER:
      case KMTL_CMD_SET_FRAGMENT_SAMPLER: {
        if (!in_render || hdr.size < sizeof(struct kmtl_cmd_set_sampler)) { bad = true; break; }
        uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_SAMPLER) ? 1u : 0u;
        struct kmtl_cmd_set_sampler c;
        memcpy(&c, rec, sizeof(c));
        if (c.index >= KMTL_MAX_SAMPLER_SLOTS) { bad = true; break; }
        if (c.sampler_handle == 0) {
          if (c.index < KMTL_VK_MAX_GFX_SAMPLERS) r_samp_idx[st][c.index] = -1;
        } else {
          ptrdiff_t sidx = find_sampler_idx(w, c.sampler_handle, req->client_id);
          if (sidx < 0) { bad = true; bad_reason = "unknown sampler handle"; break; }
          if (c.index < KMTL_VK_MAX_GFX_SAMPLERS) r_samp_idx[st][c.index] = sidx;
        }
        break;
      }

      case KMTL_CMD_DRAW_PRIMITIVES:
      case KMTL_CMD_DRAW_INDEXED_PRIMITIVES:
      case KMTL_CMD_DRAW_PRIMITIVES_INDIRECT:
      case KMTL_CMD_DRAW_INDEXED_PRIMITIVES_INDIRECT: {
        if (!in_render || cur_rpso_idx < 0) { bad = true; bad_reason = "draw without render pipeline"; break; }
        vk_render_pipeline_t *rpso = &w->render_pipelines[cur_rpso_idx];
        VkPrimitiveTopology vk_topo;
        bool is_direct_draw = false;
        bool is_indexed_draw = false;
        uint64_t draw_vstart = 0ULL, draw_vcount = 0ULL;
        uint64_t draw_base_inst = 0ULL, draw_inst_cnt = 1ULL;
        int64_t draw_base_vtx = 0;
        if (hdr.op == KMTL_CMD_DRAW_PRIMITIVES) {
          if (hdr.size < sizeof(struct kmtl_cmd_draw_primitives)) { bad = true; break; }
          struct kmtl_cmd_draw_primitives c;
          memcpy(&c, rec, sizeof(c));
          if (!kido_vk_map_primitive_type(c.primitive_type, &vk_topo) || c.instance_count == 0 ||
              c.vertex_start > UINT32_MAX || c.vertex_count > UINT32_MAX ||
              c.instance_count > UINT32_MAX || c.base_instance > UINT32_MAX ||
              c.vertex_start > (uint64_t)UINT32_MAX - c.vertex_count ||
              c.base_instance > (uint64_t)UINT32_MAX - c.instance_count) {
            bad = true;
            bad_reason = "invalid drawPrimitives arguments";
            break;
          }
          is_direct_draw = true;
          draw_vstart = c.vertex_start;
          draw_vcount = c.vertex_count;
          draw_base_inst = c.base_instance;
          draw_inst_cnt = c.instance_count;
        } else if (hdr.op == KMTL_CMD_DRAW_INDEXED_PRIMITIVES) {
          if (hdr.size < sizeof(struct kmtl_cmd_draw_indexed)) { bad = true; break; }
          struct kmtl_cmd_draw_indexed c;
          memcpy(&c, rec, sizeof(c));
          if (!kido_vk_map_primitive_type(c.primitive_type, &vk_topo) || c.index_type > 1u ||
              c.instance_count == 0 || c.index_count > UINT32_MAX || c.instance_count > UINT32_MAX ||
              c.base_instance > UINT32_MAX || c.base_vertex < INT32_MIN || c.base_vertex > INT32_MAX ||
              c.base_instance > (uint64_t)UINT32_MAX - c.instance_count) {
            bad = true;
            bad_reason = "invalid drawIndexedPrimitives arguments";
            break;
          }
          ptrdiff_t ibidx = find_buffer_idx(w, c.index_buf_handle, req->client_id);
          uint64_t elem_sz = (c.index_type == 0u) ? 2ULL : 4ULL;
          if (ibidx < 0 || (c.index_buf_offset & (elem_sz - 1ULL)) != 0 ||
              c.index_buf_offset >= w->buffers[ibidx].aligned_len ||
              c.index_count > (w->buffers[ibidx].aligned_len - c.index_buf_offset) / elem_sz) {
            bad = true;
            bad_reason = "invalid index buffer range";
            break;
          }
          TOUCH_BUF_IDX((size_t)ibidx, false);
          is_direct_draw = true;
          is_indexed_draw = true;
          draw_vcount = c.index_count;
          draw_base_vtx = c.base_vertex;
          draw_base_inst = c.base_instance;
          draw_inst_cnt = c.instance_count;
        } else if (hdr.op == KMTL_CMD_DRAW_PRIMITIVES_INDIRECT) {
          if (hdr.size < sizeof(struct kmtl_cmd_draw_indirect)) { bad = true; break; }
          struct kmtl_cmd_draw_indirect c;
          memcpy(&c, rec, sizeof(c));
          ptrdiff_t ibidx = find_buffer_idx(w, c.buf_handle, req->client_id);
          if (!kido_vk_map_primitive_type(c.primitive_type, &vk_topo) || ibidx < 0 ||
              (c.buf_offset & 3ULL) != 0 || c.buf_offset > w->buffers[ibidx].aligned_len ||
              w->buffers[ibidx].aligned_len - c.buf_offset < 16ULL) {
            bad = true;
            bad_reason = "invalid drawPrimitives indirect buffer";
            break;
          }
          TOUCH_BUF_IDX((size_t)ibidx, false);
        } else {
          if (hdr.size < sizeof(struct kmtl_cmd_draw_indexed_indirect)) { bad = true; break; }
          struct kmtl_cmd_draw_indexed_indirect c;
          memcpy(&c, rec, sizeof(c));
          ptrdiff_t idx_b = find_buffer_idx(w, c.index_buf_handle, req->client_id);
          ptrdiff_t ind_b = find_buffer_idx(w, c.indirect_buf_handle, req->client_id);
          uint64_t elem_sz = (c.index_type == 0u) ? 2ULL : 4ULL;
          if (!kido_vk_map_primitive_type(c.primitive_type, &vk_topo) || c.index_type > 1u ||
              idx_b < 0 || ind_b < 0 || (c.index_buf_offset & (elem_sz - 1ULL)) != 0 ||
              c.index_buf_offset >= w->buffers[idx_b].aligned_len ||
              (c.indirect_buf_offset & 3ULL) != 0 || c.indirect_buf_offset >= w->buffers[ind_b].aligned_len ||
              w->buffers[ind_b].aligned_len - c.indirect_buf_offset < 20ULL) {
            bad = true;
            bad_reason = "invalid drawIndexedPrimitives indirect buffers";
            break;
          }
          TOUCH_BUF_IDX((size_t)idx_b, false);
          TOUCH_BUF_IDX((size_t)ind_b, false);
        }

        /* Validate & pin vertex input buffers. */
        if (rpso->num_vtx_layouts > KMTL_MAX_VERTEX_LAYOUTS ||
            rpso->num_vtx_attrs > KMTL_MAX_VERTEX_ATTRS) {
          bad = true;
          bad_reason = "vertex layout count exceeds limit";
          break;
        }
        uint64_t vb_len[KMTL_MAX_BUFFER_SLOTS] = {0};
        uint64_t vb_off[KMTL_MAX_BUFFER_SLOTS] = {0};
        bool vb_bound[KMTL_MAX_BUFFER_SLOTS] = {false};
        for (uint32_t i = 0; i < rpso->num_vtx_layouts && !bad; i++) {
          uint32_t bslot = rpso->vtx_layouts[i].layout_index;
          if (bslot >= KMTL_MAX_BUFFER_SLOTS) {
            bad = true;
            bad_reason = "vertex layout index out of range";
            break;
          }
          if (r_is_bytes[0][bslot]) {
            vb_bound[bslot] = true;
            vb_len[bslot] = r_bytes_len[0][bslot];
            vb_off[bslot] = 0ULL;
            continue;
          }
          if (r_buf_idx[0][bslot] < 0) {
            bad = true;
            bad_reason = "missing vertex input buffer binding";
            break;
          }
          TOUCH_BUF_IDX((size_t)r_buf_idx[0][bslot], false);
          if (bad) break;
          vb_bound[bslot] = true;
          vb_len[bslot] = w->buffers[r_buf_idx[0][bslot]].aligned_len;
          vb_off[bslot] = r_buf_off[0][bslot];
          if (vb_off[bslot] >= vb_len[bslot]) {
            bad = true;
            bad_reason = "vertex buffer offset out of range";
            break;
          }
        }
        if (!bad && is_direct_draw && rpso->num_vtx_layouts > 0u &&
            !kido_vk_validate_draw_bounds(rpso->vtx_attrs, rpso->num_vtx_attrs,
                                            rpso->vtx_layouts, rpso->num_vtx_layouts,
                                            vb_len, vb_off, vb_bound, is_indexed_draw,
                                            draw_vstart, draw_vcount, draw_base_vtx,
                                            draw_base_inst, draw_inst_cnt)) {
          bad = true;
          bad_reason = "draw range exceeds bound vertex buffer";
          break;
        }
        /* Validate & pin vertex (set 0) and fragment (set 1) shader resources. */
        const kido_spv_info_t *stage_spvs[2] = {&rpso->vtx_spv, rpso->has_frag ? &rpso->frag_spv : NULL};
        bool stage_bin[2] = {rpso->vtx_is_binary, rpso->frag_is_binary};
        for (uint32_t st = 0; st < 2u && !bad; st++) {
          const kido_spv_info_t *spv = stage_spvs[st];
          if (!spv) continue;
          for (uint32_t bi = 0; bi < spv->num_bindings && !bad; bi++) {
            const kido_spv_binding_t *bd = &spv->bindings[bi];
            if (bd->set != st) continue;
            if (bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER ||
                bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER) {
              if (bd->binding >= KMTL_MAX_BUFFER_SLOTS) { bad = true; break; }
              uint32_t s = bd->binding;
              if (r_is_bytes[st][s]) continue;
              if (r_buf_idx[st][s] < 0) {
                if (w->dummy_buf != VK_NULL_HANDLE) continue;
                bad = true;
                bad_reason = "missing shader buffer binding for draw";
                break;
              }
              uint64_t req_align = (bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER)
                                       ? w->props.limits.minUniformBufferOffsetAlignment
                                       : w->staging_align;
              if (req_align > 1u &&
                  (!stage_bin[st] || bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER || s >= 16u) &&
                  (r_buf_off[st][s] % req_align) != 0) {
                bad = true;
                bad_reason = "unaligned shader buffer offset for draw";
                break;
              }
              TOUCH_BUF_IDX((size_t)r_buf_idx[st][s], !bd->readonly);
            } else if (bd->desc_type == VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE ||
                       bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE) {
              if (bd->binding < KMTL_VK_TEX_BINDING_BASE ||
                  bd->binding >= KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {
                bad = true;
                break;
              }
              uint32_t tslot = bd->binding - KMTL_VK_TEX_BINDING_BASE;
              if (r_tex_idx[st][tslot] < 0) {
                if ((bd->image_dim == 2u ? w->dummy_view_3d : w->dummy_view_2d) != VK_NULL_HANDLE) {
                  continue;
                }
                bad = true;
                bad_reason = "missing shader texture binding for draw";
                break;
              }
              TOUCH_TEX_IDX((size_t)r_tex_idx[st][tslot]);
            } else if (bd->desc_type == VK_DESCRIPTOR_TYPE_SAMPLER) {
              if (bd->binding < KMTL_VK_SAMP_BINDING_BASE ||
                  bd->binding >= KMTL_VK_SAMP_BINDING_BASE + KMTL_VK_MAX_GFX_SAMPLERS) {
                bad = true;
                break;
              }
              uint32_t sslot = bd->binding - KMTL_VK_SAMP_BINDING_BASE;
              if (r_samp_idx[st][sslot] < 0) {
                if (w->dummy_sampler != VK_NULL_HANDLE) continue;
                bad = true;
                bad_reason = "missing shader sampler binding for draw";
                break;
              }
              TOUCH_SAMP_IDX((size_t)r_samp_idx[st][sslot]);
            } else if (bd->desc_type == VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER) {
              if (bd->binding < KMTL_VK_TEX_BINDING_BASE ||
                  bd->binding >= KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {
                bad = true;
                break;
              }
              uint32_t tslot = bd->binding - KMTL_VK_TEX_BINDING_BASE;
              if (r_tex_idx[st][tslot] < 0) {
                if ((bd->image_dim == 2u ? w->dummy_view_3d : w->dummy_view_2d) == VK_NULL_HANDLE) {
                  bad = true;
                  bad_reason = "missing combined texture/sampler binding for draw";
                  break;
                }
              } else {
                TOUCH_TEX_IDX((size_t)r_tex_idx[st][tslot]);
              }
              if (r_samp_idx[st][tslot] < 0) {
                if (w->dummy_sampler == VK_NULL_HANDLE) {
                  bad = true;
                  bad_reason = "missing combined texture/sampler binding for draw";
                  break;
                }
              } else {
                TOUCH_SAMP_IDX((size_t)r_samp_idx[st][tslot]);
              }
            } else if (bd->desc_type == VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT) {
              if (st != 1u || bd->input_att_index >= KMTL_MAX_COLOR_ATTACHMENTS ||
                  (rp_color_att_mask & (1u << bd->input_att_index)) == 0u) {
                bad = true;
                bad_reason = "fragment framebuffer fetch references unbound color attachment";
                break;
              }
            }
          }
        }
        if (!bad && rpso->vtx_immediate_size > 0u) {
          uint32_t s = rpso->vtx_immediate_slot;
          if (s >= KMTL_MAX_BUFFER_SLOTS) {
            bad = true;
            bad_reason = "invalid vertex immediate slot";
          } else if (r_is_bytes[0][s]) {
            if (r_bytes_len[0][s] == 0u) {
              bad = true;
              bad_reason = "empty setVertexBytes payload for immediate push constant";
            }
          } else if (r_buf_idx[0][s] >= 0) {
            vk_buffer_t *ib = &w->buffers[r_buf_idx[0][s]];
            bool written_now = (ib->last_touch_gen == touch_gen &&
                                slot->touched_written[ib->last_touch_pos]);
            if (!buf_cpu_read_ptr(w, ib) || ib->gpu_dirty || ib->inflight_write_refs > 0 ||
                written_now || r_buf_off[0][s] >= ib->aligned_len ||
                (ib->aligned_len - r_buf_off[0][s]) < (uint64_t)rpso->vtx_immediate_size) {
              bad = true;
              bad_reason = "vertex immediate push constant requires coherent buffer or setBytes";
            } else {
              TOUCH_BUF_IDX((size_t)r_buf_idx[0][s], false);
            }
          } else {
            bad = true;
            bad_reason = "missing vertex buffer binding for immediate push constant";
          }
        }
        break;
      }

      case KMTL_CMD_PRESENT_DRAWABLE: {
        if (!w->display.enabled || !w->has_graphics || !w->surfaces_init) {
          bad = true;
          bad_status = KMTL_ERR_UNSUPP;
          bad_reason = "display presentation not supported on worker";
          break;
        }
        if (hdr.size != sizeof(struct kmtl_cmd_present_drawable)) {
          bad = true;
          bad_reason = "invalid presentDrawable command size";
          break;
        }
        struct kmtl_cmd_present_drawable pc;
        memcpy(&pc, rec, sizeof(pc));
        kmtl_surface_t *surf = kmtl_surface_find(&w->surfaces, pc.surface_handle, req->client_id);
        uint32_t sidx = 0u;
        uint64_t tex_h = 0u;
        if (!surf || !kmtl_surface_validate_present(surf, pc.drawable_id, &sidx, &tex_h)) {
          bad = true;
          bad_status = KMTL_ERR_INVAL;
          bad_reason = "invalid surface or drawable for presentDrawable";
          break;
        }
        if ((pc.flags & KMTL_PRESENT_FLAG_DISCARD) == 0u) {
          ptrdiff_t tidx = find_texture_idx(w, tex_h, req->client_id);
          if (tidx < 0) {
            bad = true;
            bad_status = KMTL_ERR_INVAL;
            bad_reason = "swapchain drawable texture missing";
            break;
          }
          TOUCH_TEX_IDX((size_t)tidx);
        }
        break;
      }

      default:
        bad = true;
        break;
      }
    }
  }
  #undef TOUCH_BUF_IDX
  #undef TOUCH_PSO_IDX
  #undef TOUCH_TEX_IDX
  #undef TOUCH_SAMP_IDX
  #undef VALIDATE_TOUCH_COMPUTE_BINDINGS
  #undef TOUCH_RPSO_IDX

  if (bad) {
    cmd_slot_release_idle(w, slot);
    return send_err(w->sock_fd, bad_status, bad_reason, out_cap);
  }

  /* Pass 2: Pre-submit CPU->GPU coherency sync once over all touched buffers. */
  for (size_t i = 0; i < slot->n_touched; i++) {
    vk_buffer_t *b = &w->buffers[slot->touched_idx[i]];
    if (b->is_dmabuf || b->is_host_ptr) {
      if (!w->dma_coherent && !host_preflushed) {
#if defined(__aarch64__)
        if (b->inflight_write_refs > 0) {
          /* Do not race CPU cache clean/invalidate against an in-flight GPU DMA write. */
          if (!drain_all_inflight(w)) {
            cmd_slot_release_idle(w, slot);
            send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
            return false;
          }
          b = &w->buffers[slot->touched_idx[i]];
        }
        if (w->shm_base) {
          arm64_flush_poc_parallel(w, w->shm_base + b->shm_offset, (size_t)b->aligned_len,
                                   slot->touched_written[i]);
          if (slot->touched_written[i] && b->gpu_dirty) {
            b->gpu_dirty = false;
            if (w->gpu_dirty_count > 0) w->gpu_dirty_count--;
          }
        }
#else
        if (b->is_dmabuf) {
          if (b->inflight_refs > 0) {
            if (!drain_all_inflight(w)) {
              cmd_slot_release_idle(w, slot);
              send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
              return false;
            }
            b = &w->buffers[slot->touched_idx[i]];
          }
          dmabuf_sync(b->dmabuf_fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW);
        }
#endif
      }
    } else if (b->mapped && w->shm_base) {
      /* Staging memcpy must not race with an earlier in-flight GPU slot touching this buffer. */
      if (b->inflight_refs > 0) {
        if (!drain_all_inflight(w)) {
          cmd_slot_release_idle(w, slot);
          send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
          return false;
        }
        /* Re-fetch pointer after drain (w->buffers does not realloc during drain). */
        b = &w->buffers[slot->touched_idx[i]];
      }
      memcpy(b->mapped, w->shm_base + b->shm_offset, (size_t)b->aligned_len);
    }
  }

  /* Snapshot mip_layouts before Pass 3 recording so failed unsubmitted CBs can roll back cleanly. */
  if (!slot_snapshot_tex_layouts(w, slot)) {
    cmd_slot_release_idle(w, slot);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM snapshotting texture layouts", out_cap);
  }

  /*
   * Fast async commit reply: once Pass 1 stream validation and Pass 2
   * CPU->GPU coherency sync have succeeded, an async commit only returns the
   * assigned sequence number. Replying before vkBeginCommandBuffer +
   * vkQueueSubmit cuts the virtio RPC latency from ~120-260 us down to ~25 us
   * so guest VirtioMetalDevice stays inside its 60 us spin window even when
   * KVM GICv2 SPIs are delayed, while keeping strict FIFO ordering on sock_fd
   * because the next RPC is not read until Pass 3 submits to Vulkan.
   */
  bool early_replied = false;
  uint64_t seq = 0;
  if ((req->arg0 & (KMTL_COMMIT_WAIT_COMPLETED | KMTL_COMMIT_WAIT_SCHEDULED)) == 0 &&
      q->comp_slot_idx > 0 && q->last_error == 0) {
    seq = ++q->submitted_seq;
    struct kmtl_resp_hdr resp;
    memset(&resp, 0, sizeof(resp));
    resp.status = KMTL_OK;
    resp.arg0 = seq;
    if (!send_resp(w->sock_fd, resp, NULL, 0, out_cap)) {
      cmd_slot_release_idle(w, slot);
      return false;
    }
    early_replied = true;
  }

  /* Pass 3: Record Vulkan command buffer(s), splitting only on small GPUs or staging wrap. */
  VkCommandBuffer cmd_buf = slot->cmd_buf;

  slot_reset_desc_pools(w, slot);
  vkResetCommandBuffer(cmd_buf, 0);
  VkCommandBufferBeginInfo cbbi = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
      .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
  };
  if (vkBeginCommandBuffer(cmd_buf, &cbbi) != VK_SUCCESS) {
    cmd_slot_release_idle(w, slot);
    if (early_replied) {
      fail_early_replied_queue(w, q, seq, KMTL_ERR_GPU, true);
      return false;
    }
    return send_err(w->sock_fd, KMTL_ERR_GPU, "vkBeginCommandBuffer failed", out_cap);
  }

  bool use_ts = w->has_timestamps && slot->query_pool != VK_NULL_HANDLE;
  if (use_ts) {
    vkCmdResetQueryPool(cmd_buf, slot->query_pool, 0, 2);
    vkCmdWriteTimestamp(cmd_buf, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, slot->query_pool, 0);
  }

  ptrdiff_t cur_pso_idx = -1;
  bool in_comp_concurrent = false;
  ptrdiff_t bound_buf_idx[KMTL_MAX_BUFFER_SLOTS];
  ptrdiff_t comp_accel_idx[KMTL_MAX_BUFFER_SLOTS];
  for (uint32_t s = 0; s < KMTL_MAX_BUFFER_SLOTS; s++) {
    bound_buf_idx[s] = -1;
    comp_accel_idx[s] = -1;
  }
  uint64_t bound_off[KMTL_MAX_BUFFER_SLOTS] = {0};
  bool bound_is_bytes[KMTL_MAX_BUFFER_SLOTS] = {false};
  const uint8_t *bound_bytes_src[KMTL_MAX_BUFFER_SLOTS] = {NULL};
  uint64_t bound_bytes_off[KMTL_MAX_BUFFER_SLOTS] = {0};
  uint32_t bound_bytes_len[KMTL_MAX_BUFFER_SLOTS] = {0};
  ptrdiff_t comp_tex_idx[KMTL_VK_MAX_GFX_TEXTURES];
  ptrdiff_t comp_samp_idx[KMTL_VK_MAX_GFX_SAMPLERS];
  for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_TEXTURES; i++) comp_tex_idx[i] = -1;
  for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_SAMPLERS; i++) comp_samp_idx[i] = -1;

  vk_render_enc_state_t rs;
  memset(&rs, 0, sizeof(rs));
  rs.cur_rpso_idx = -1;

  uint64_t staging_cursor = 0;
  kido_vk_align_cache_reset(&slot->align_cache);
  uint32_t chunk_dispatches = 0;
  uint64_t chunk_workgroups = 0;
  bool any_gpu_cmd = false;
  bool did_intermediate_flush = false;
  bool submitted_pending = false;
  uint64_t first_submit_ns = 0;
  bool gpu_fatal = false;
  uint64_t cur_enc_id = (w->commit_gen << 24) + 1ULL;

  size_t pos = 0;
  while (pos < stream_len && !bad) {
    struct kmtl_cmd_hdr hdr;
    memcpy(&hdr, stream + pos, sizeof(hdr));
    const uint8_t *rec = stream + pos;
    pos += hdr.size;

    switch (hdr.op) {
    case KMTL_CMD_BEGIN_COMPUTE:
      cur_enc_id++;
      in_comp_concurrent = (hdr.flags == 1u);
      cur_pso_idx = -1;
      for (uint32_t s = 0; s < KMTL_MAX_BUFFER_SLOTS; s++) {
        bound_buf_idx[s] = -1;
        comp_accel_idx[s] = -1;
      }
      for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_TEXTURES; i++) comp_tex_idx[i] = -1;
      for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_SAMPLERS; i++) comp_samp_idx[i] = -1;
      memset(bound_off, 0, sizeof(bound_off));
      memset(bound_is_bytes, 0, sizeof(bound_is_bytes));
      memset(bound_bytes_src, 0, sizeof(bound_bytes_src));
      memset(bound_bytes_len, 0, sizeof(bound_bytes_len));
      break;

    case KMTL_CMD_BEGIN_BLIT:
    case KMTL_CMD_BEGIN_ACCEL_STRUCT:
      cur_enc_id++;
      break;

    case KMTL_CMD_BUILD_ACCEL_STRUCT: {
      struct kmtl_cmd_build_accel_struct c;
      memcpy(&c, rec, sizeof(c));
      ptrdiff_t dst_idx = find_accel_struct_idx(w, c.dst_as_handle, req->client_id);
      ptrdiff_t scr_idx = find_buffer_idx(w, c.scratch_buf_handle, req->client_id);
      if (dst_idx < 0 || scr_idx < 0) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = "missing AS or scratch buffer during record";
        break;
      }
      vk_accel_struct_t *dst_as = &w->accel_structs[dst_idx];
      vk_buffer_t *scr_buf = &w->buffers[scr_idx];
      uint64_t scr_len = scr_buf->requested_len ? scr_buf->requested_len : scr_buf->aligned_len;
      vk_barrier_batch_t as_batch;
      vk_barrier_batch_init(&as_batch);
      vk_barrier_buf_access(w, cmd_buf, &as_batch, scr_buf,
                            VK_PIPELINE_STAGE_2_ACCELERATION_STRUCTURE_BUILD_BIT_KHR,
                            VK_ACCESS_2_ACCELERATION_STRUCTURE_READ_BIT_KHR |
                                VK_ACCESS_2_ACCELERATION_STRUCTURE_WRITE_BIT_KHR,
                            true, cur_enc_id, false);

      if (c.desc.kind == KMTL_AS_KIND_BOTTOM) {
        struct kmtl_accel_tri_geom geoms[KMTL_MAX_AS_GEOMETRIES];
        kido_rt_geom_bufs_t gbufs[KMTL_MAX_AS_GEOMETRIES];
        memset(gbufs, 0, sizeof(gbufs));
        for (uint32_t gi = 0; gi < c.desc.geometry_count; gi++) {
          memcpy(&geoms[gi], rec + sizeof(c) + (size_t)gi * sizeof(struct kmtl_accel_tri_geom),
                 sizeof(struct kmtl_accel_tri_geom));
          ptrdiff_t vb = find_buffer_idx(w, geoms[gi].vertex_buf_handle, req->client_id);
          vk_barrier_buf_access(w, cmd_buf, &as_batch, &w->buffers[vb],
                                VK_PIPELINE_STAGE_2_ACCELERATION_STRUCTURE_BUILD_BIT_KHR,
                                VK_ACCESS_2_SHADER_READ_BIT, false, cur_enc_id, false);
          gbufs[gi].vertex_buf = w->buffers[vb].buffer;
          gbufs[gi].vertex_buf_len = w->buffers[vb].requested_len ? w->buffers[vb].requested_len
                                                                  : w->buffers[vb].aligned_len;
          if (geoms[gi].index_buf_handle != 0u) {
            ptrdiff_t ib = find_buffer_idx(w, geoms[gi].index_buf_handle, req->client_id);
            vk_barrier_buf_access(w, cmd_buf, &as_batch, &w->buffers[ib],
                                  VK_PIPELINE_STAGE_2_ACCELERATION_STRUCTURE_BUILD_BIT_KHR,
                                  VK_ACCESS_2_SHADER_READ_BIT, false, cur_enc_id, false);
            gbufs[gi].index_buf = w->buffers[ib].buffer;
            gbufs[gi].index_buf_len = w->buffers[ib].requested_len ? w->buffers[ib].requested_len
                                                                   : w->buffers[ib].aligned_len;
          }
          if (geoms[gi].transform_buf_handle != 0u) {
            ptrdiff_t tb = find_buffer_idx(w, geoms[gi].transform_buf_handle, req->client_id);
            vk_barrier_buf_access(w, cmd_buf, &as_batch, &w->buffers[tb],
                                  VK_PIPELINE_STAGE_2_ACCELERATION_STRUCTURE_BUILD_BIT_KHR,
                                  VK_ACCESS_2_SHADER_READ_BIT, false, cur_enc_id, false);
            gbufs[gi].transform_buf = w->buffers[tb].buffer;
            gbufs[gi].transform_buf_len = w->buffers[tb].requested_len
                                              ? w->buffers[tb].requested_len
                                              : w->buffers[tb].aligned_len;
          }
        }
        vk_barrier_batch_flush(w, cmd_buf, &as_batch);
        if (!vk_rt_record_build_blas(w->device, &w->rt_fn, &w->rt_limits, cmd_buf, w->has_sync2,
                                     w->pfn_cmd_pipeline_barrier2, dst_as, scr_buf->buffer,
                                     c.scratch_buf_offset, scr_len, &c.desc, geoms,
                                     gbufs)) {
          bad = true;
          gpu_fatal = did_intermediate_flush;
          bad_reason = "vkCmdBuildAccelerationStructuresKHR (BLAS) failed";
          break;
        }
      } else {
        const uint8_t *inst_ptr = NULL;
        uint64_t inst_len = 0u;
        if (c.desc.instance_count > 0u) {
          ptrdiff_t ib = find_buffer_idx(w, c.desc.instance_buf_handle, req->client_id);
          vk_barrier_buf_access(w, cmd_buf, &as_batch, &w->buffers[ib],
                                VK_PIPELINE_STAGE_2_ACCELERATION_STRUCTURE_BUILD_BIT_KHR,
                                VK_ACCESS_2_SHADER_READ_BIT, false, cur_enc_id, false);
          inst_ptr = buf_cpu_read_ptr(w, &w->buffers[ib]);
          inst_len = w->buffers[ib].requested_len ? w->buffers[ib].requested_len
                                                  : w->buffers[ib].aligned_len;
        }
        vk_barrier_batch_flush(w, cmd_buf, &as_batch);
        VkDeviceAddress blas_addrs[KMTL_MAX_AS_BLAS_REFS];
        bool blas_ok = true;
        for (uint32_t bi = 0; bi < c.desc.blas_count; bi++) {
          uint64_t bh = 0u;
          memcpy(&bh, rec + sizeof(c) + (size_t)bi * sizeof(uint64_t), sizeof(uint64_t));
          ptrdiff_t bidx = find_accel_struct_idx(w, bh, req->client_id);
          if (bidx < 0 || !w->accel_structs[bidx].built ||
              w->accel_structs[bidx].kind != KMTL_AS_KIND_BOTTOM ||
              w->accel_structs[bidx].dev_addr == 0u) {
            blas_ok = false;
            break;
          }
          blas_addrs[bi] = w->accel_structs[bidx].dev_addr;
        }
        if (!blas_ok ||
            !vk_rt_record_build_tlas(w->device, &w->mem_props, &w->rt_fn, &w->rt_limits, cmd_buf,
                                     w->has_sync2, w->pfn_cmd_pipeline_barrier2, dst_as,
                                     scr_buf->buffer, c.scratch_buf_offset, scr_len,
                                     &c.desc, inst_ptr, inst_len, blas_addrs, c.desc.blas_count)) {
          bad = true;
          gpu_fatal = did_intermediate_flush;
          bad_reason = "vkCmdBuildAccelerationStructuresKHR (TLAS) failed";
          break;
        }
      }
      any_gpu_cmd = true;
      break;
    }

    case KMTL_CMD_SET_COMPUTE_ACCEL_STRUCT: {
      struct kmtl_cmd_set_accel_struct c;
      memcpy(&c, rec, sizeof(c));
      if (c.index < KMTL_MAX_BUFFER_SLOTS) {
        comp_accel_idx[c.index] =
            c.as_handle ? find_accel_struct_idx(w, c.as_handle, req->client_id) : -1;
      }
      break;
    }

    case KMTL_CMD_END_ENCODER:
      if (rs.active) {
        if (rs.occ_active && slot->occ_query_pool) {
          vkCmdEndQuery(cmd_buf, slot->occ_query_pool, rs.occ_cur_query);
          rs.occ_active = false;
        }
        if (rs.using_legacy_rp) {
          vkCmdEndRenderPass(cmd_buf);
        } else {
          w->pfn_cmd_end_rendering(cmd_buf);
        }
        if (rs.occ_rec_count > 0u && slot->occ_query_pool) {
          vk_barrier_batch_t occ_batch;
          vk_barrier_batch_init(&occ_batch);
          for (uint32_t qi = 0u; qi < rs.occ_rec_count; qi++) {
            ptrdiff_t bidx = rs.occ_rec_buf[qi];
            if (bidx >= 0 && (size_t)bidx < w->buffers_cap && w->buffers[bidx].active) {
              vk_barrier_buf_access(w, cmd_buf, &occ_batch, &w->buffers[bidx],
                                    VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                                    VK_ACCESS_2_TRANSFER_WRITE_BIT,
                                    true, cur_enc_id, false);
            }
          }
          vk_barrier_batch_flush(w, cmd_buf, &occ_batch);
          for (uint32_t qi = 0u; qi < rs.occ_rec_count; qi++) {
            ptrdiff_t bidx = rs.occ_rec_buf[qi];
            if (bidx >= 0 && (size_t)bidx < w->buffers_cap && w->buffers[bidx].active) {
              vkCmdCopyQueryPoolResults(
                  cmd_buf, slot->occ_query_pool, rs.occ_rec_qidx[qi], 1u,
                  w->buffers[bidx].buffer, rs.occ_rec_off[qi], sizeof(uint64_t),
                  VK_QUERY_RESULT_64_BIT | VK_QUERY_RESULT_WAIT_BIT);
            }
          }
        }
        rs.active = false;
        rs.using_legacy_rp = false;
        rs.cur_rpso_idx = -1;
      } else {
        in_comp_concurrent = false;
        cur_pso_idx = -1;
        memset(bound_is_bytes, 0, sizeof(bound_is_bytes));
        memset(bound_bytes_src, 0, sizeof(bound_bytes_src));
        memset(bound_bytes_len, 0, sizeof(bound_bytes_len));
      }
      cur_enc_id++;
      break;

    case KMTL_CMD_SET_PIPELINE: {
      struct kmtl_cmd_set_pipeline c;
      memcpy(&c, rec, sizeof(c));
      cur_pso_idx = find_pipeline_idx(w, c.pso_handle, req->client_id);
      break;
    }

    case KMTL_CMD_SET_BUFFER: {
      struct kmtl_cmd_set_buffer c;
      memcpy(&c, rec, sizeof(c));
      bound_is_bytes[c.index] = false;
      bound_bytes_src[c.index] = NULL;
      bound_bytes_len[c.index] = 0;
      if (c.buf_handle == 0) {
        bound_buf_idx[c.index] = -1;
        bound_off[c.index] = 0;
      } else {
        bound_buf_idx[c.index] = find_buffer_idx(w, c.buf_handle, req->client_id);
        bound_off[c.index] = c.offset;
      }
      break;
    }

    case KMTL_CMD_SET_BUFFER_OFFSET: {
      struct kmtl_cmd_set_buffer_offset c;
      memcpy(&c, rec, sizeof(c));
      bound_off[c.index] = c.offset;
      break;
    }

    case KMTL_CMD_SET_BYTES: {
      struct kmtl_cmd_set_bytes c;
      memcpy(&c, rec, sizeof(c));
      if (!slot_ensure_staging(w, slot)) {
        bad = true;
        bad_status = KMTL_ERR_NOMEM;
        gpu_fatal = did_intermediate_flush;
        bad_reason = "failed to allocate slot staging buffer";
        break;
      }
      uint64_t off = align_up(staging_cursor, w->staging_align);
      if (off + c.length > w->slot_staging_bytes) {
        bound_is_bytes[c.index] = false;
        bound_bytes_src[c.index] = NULL;
        bound_bytes_len[c.index] = 0;
        if (!any_gpu_cmd) {
          if (!repack_active_set_bytes(w, slot, bound_is_bytes, bound_bytes_src, bound_bytes_off,
                                       bound_bytes_len, &staging_cursor)) {
            bad = true;
            gpu_fatal = did_intermediate_flush;
            bad_reason = "staging buffer exhausted for setBytes";
            break;
          }
        } else if (!flush_commit_chunk(w, slot,
                                       bound_is_bytes, bound_bytes_src, bound_bytes_off, bound_bytes_len,
                                       &staging_cursor, &chunk_dispatches, &chunk_workgroups,
                                       &any_gpu_cmd, &did_intermediate_flush, &first_submit_ns, &use_ts,
                                       &submitted_pending)) {
          bad = true;
          gpu_fatal = true;
          bad_reason = "intermediate command buffer chunk flush failed";
          break;
        }
        off = align_up(staging_cursor, w->staging_align);
        if (off + c.length > w->slot_staging_bytes) {
          bad = true;
          gpu_fatal = did_intermediate_flush;
          bad_reason = "staging buffer exhausted for setBytes";
          break;
        }
      }
      memcpy(slot->staging_ptr + off, rec + sizeof(c), c.length);
      staging_cursor = off + c.length;
      slot_note_staging_write(slot, staging_cursor);
      bound_buf_idx[c.index] = -1;
      bound_is_bytes[c.index] = true;
      bound_bytes_src[c.index] = rec + sizeof(c);
      bound_bytes_off[c.index] = off;
      bound_bytes_len[c.index] = c.length;
      break;
    }

    case KMTL_CMD_SET_TG_MEM:
      break;

    case KMTL_CMD_SET_COMPUTE_TEXTURE: {
      struct kmtl_cmd_set_texture c;
      memcpy(&c, rec, sizeof(c));
      if (c.index < KMTL_VK_MAX_GFX_TEXTURES) {
        comp_tex_idx[c.index] = c.tex_handle ? find_texture_idx(w, c.tex_handle, req->client_id) : -1;
      }
      break;
    }

    case KMTL_CMD_SET_COMPUTE_SAMPLER: {
      struct kmtl_cmd_set_sampler c;
      memcpy(&c, rec, sizeof(c));
      if (c.index < KMTL_VK_MAX_GFX_SAMPLERS) {
        comp_samp_idx[c.index] = c.sampler_handle ? find_sampler_idx(w, c.sampler_handle, req->client_id) : -1;
      }
      break;
    }

    case KMTL_CMD_DISPATCH_THREADGROUPS:
    case KMTL_CMD_DISPATCH_THREADS: {
      vk_pipeline_t *cur_pso = &w->pipelines[cur_pso_idx];
      struct kmtl_cmd_dispatch c;
      memcpy(&c, rec, sizeof(c));
      uint64_t ngx = c.gx, ngy = c.gy, ngz = c.gz;
      if (hdr.op == KMTL_CMD_DISPATCH_THREADS) {
        ngx = (c.gx + c.tx - 1) / c.tx;
        ngy = (c.gy + c.ty - 1) / c.ty;
        ngz = (c.gz + c.tz - 1) / c.tz;
      }
      uint64_t disp_wgs = ngx;
      if (ngy > 0 && disp_wgs <= UINT64_MAX / ngy) disp_wgs *= ngy;
      else disp_wgs = UINT64_MAX;
      if (ngz > 0 && disp_wgs <= UINT64_MAX / ngz) disp_wgs *= ngz;
      else disp_wgs = UINT64_MAX;
      bool split_disp = (w->max_chunk_dispatches > 0 && chunk_dispatches >= w->max_chunk_dispatches);
      bool split_wg = (w->max_chunk_workgroups > 0 &&
                       (chunk_workgroups >= w->max_chunk_workgroups ||
                        (disp_wgs <= w->max_chunk_workgroups &&
                         chunk_workgroups > w->max_chunk_workgroups - disp_wgs)));
      if (any_gpu_cmd && (split_disp || split_wg)) {
        if (!flush_commit_chunk(w, slot,
                                bound_is_bytes, bound_bytes_src, bound_bytes_off, bound_bytes_len,
                                &staging_cursor, &chunk_dispatches, &chunk_workgroups,
                                &any_gpu_cmd, &did_intermediate_flush, &first_submit_ns, &use_ts,
                                &submitted_pending)) {
          bad = true;
          gpu_fatal = true;
          bad_reason = "intermediate command buffer chunk flush failed";
          break;
        }
      }
      VkPipeline pipe = get_or_create_vk_pipeline(w, slot, cur_pso, (uint32_t)c.tx, (uint32_t)c.ty, (uint32_t)c.tz);
      if (!pipe) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = "vkCreateComputePipelines failed";
        break;
      }

      if (!sync_compute_dispatch_resources(w, slot, cmd_buf, cur_pso, bound_buf_idx, bound_is_bytes,
                                           comp_tex_idx, -1, cur_enc_id, in_comp_concurrent)) {
        bad = true;
        gpu_fatal = did_intermediate_flush || w->aux_gpu_fault;
        bad_reason = "deferred texture clear failed before compute dispatch";
        break;
      }

      if (!bind_stage_descriptor_set(w, slot, VK_PIPELINE_BIND_POINT_COMPUTE, cur_pso->pipe_layout,
                                     cur_pso->ds_layout, false, 0u, &cur_pso->spv_info, cur_pso->binding_mask,
                                     cur_pso->is_binary, cur_pso->immediate_size > 0u, &staging_cursor,
                                     bound_buf_idx, bound_off, bound_is_bytes,
                                     bound_bytes_off, bound_bytes_len, comp_tex_idx, comp_samp_idx,
                                     comp_accel_idx, NULL, NULL)) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = "vkAllocateDescriptorSets failed";
        break;
      }

      if (cur_pso->immediate_size > 0u) {
        uint32_t s = cur_pso->immediate_slot;
        uint8_t imm_pc[KIDO_AIR2_MAX_IMMEDIATE_BYTES];
        const uint8_t *bmapped = NULL;
        uint64_t blen = 0ULL;
        uint64_t boff = 0ULL;
        bool bdirty = false;
        if (!bound_is_bytes[s] && bound_buf_idx[s] >= 0 &&
            (size_t)bound_buf_idx[s] < w->buffers_cap && w->buffers[bound_buf_idx[s]].active) {
          const vk_buffer_t *b = &w->buffers[bound_buf_idx[s]];
          bmapped = buf_cpu_read_ptr(w, b);
          blen = b->aligned_len;
          boff = bound_off[s];
          bdirty = b->gpu_dirty;
        }
        if (!kido_vk_pack_immediate_push_data(
                cur_pso->immediate_size, w->props.limits.maxPushConstantsSize, bound_is_bytes[s],
                bound_bytes_src[s], bound_bytes_len[s], bmapped, blen, boff, bdirty, imm_pc,
                sizeof(imm_pc))) {
          bad = true;
          gpu_fatal = did_intermediate_flush;
          bad_reason = "failed to pack compute immediate push constants";
          break;
        }
        vkCmdPushConstants(cmd_buf, cur_pso->pipe_layout, VK_SHADER_STAGE_COMPUTE_BIT, 0,
                           cur_pso->immediate_size, imm_pc);
      } else {
        uint32_t ptr_pc[32] = {0};
        for (uint32_t s = 0; s < 16u; s++) {
          if (bound_is_bytes[s]) {
            ptr_pc[s] = KMTL_PTR_TAG_BYTES | s;
            ptr_pc[16u + s] = 0u;
          } else if (bound_buf_idx[s] >= 0) {
            ptr_pc[s] = (uint32_t)w->buffers[bound_buf_idx[s]].handle;
            ptr_pc[16u + s] = (uint32_t)bound_off[s];
          }
        }
        vkCmdPushConstants(cmd_buf, cur_pso->pipe_layout, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(ptr_pc), ptr_pc);
      }
      vkCmdBindPipeline(cmd_buf, VK_PIPELINE_BIND_POINT_COMPUTE, pipe);
      vkCmdDispatch(cmd_buf, (uint32_t)ngx, (uint32_t)ngy, (uint32_t)ngz);
      chunk_dispatches++;
      if (disp_wgs <= UINT64_MAX - chunk_workgroups) chunk_workgroups += disp_wgs;
      else chunk_workgroups = UINT64_MAX;
      any_gpu_cmd = true;
      break;
    }

    case KMTL_CMD_DISPATCH_INDIRECT: {
      bool split_disp = (w->max_chunk_dispatches > 0 && chunk_dispatches >= w->max_chunk_dispatches);
      bool split_wg = (w->max_chunk_workgroups > 0 && chunk_workgroups >= w->max_chunk_workgroups);
      if (any_gpu_cmd && (split_disp || split_wg)) {
        if (!flush_commit_chunk(w, slot,
                                bound_is_bytes, bound_bytes_src, bound_bytes_off, bound_bytes_len,
                                &staging_cursor, &chunk_dispatches, &chunk_workgroups,
                                &any_gpu_cmd, &did_intermediate_flush, &first_submit_ns, &use_ts,
                                &submitted_pending)) {
          bad = true;
          gpu_fatal = true;
          bad_reason = "intermediate command buffer chunk flush failed";
          break;
        }
      }
      vk_pipeline_t *cur_pso = &w->pipelines[cur_pso_idx];
      struct kmtl_cmd_dispatch_indirect c;
      memcpy(&c, rec, sizeof(c));
      ptrdiff_t ibidx = find_buffer_idx(w, c.buf_handle, req->client_id);
      VkPipeline pipe = get_or_create_vk_pipeline(w, slot, cur_pso, (uint32_t)c.tx, (uint32_t)c.ty, (uint32_t)c.tz);
      if (!pipe) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = "vkCreateComputePipelines failed";
        break;
      }
      if (!sync_compute_dispatch_resources(w, slot, cmd_buf, cur_pso, bound_buf_idx, bound_is_bytes,
                                           comp_tex_idx, ibidx, cur_enc_id, in_comp_concurrent)) {
        bad = true;
        gpu_fatal = did_intermediate_flush || w->aux_gpu_fault;
        bad_reason = "deferred texture clear failed before indirect compute dispatch";
        break;
      }
      if (!bind_stage_descriptor_set(w, slot, VK_PIPELINE_BIND_POINT_COMPUTE, cur_pso->pipe_layout,
                                     cur_pso->ds_layout, false, 0u, &cur_pso->spv_info, cur_pso->binding_mask,
                                     cur_pso->is_binary, cur_pso->immediate_size > 0u, &staging_cursor,
                                     bound_buf_idx, bound_off, bound_is_bytes,
                                     bound_bytes_off, bound_bytes_len, comp_tex_idx, comp_samp_idx,
                                     comp_accel_idx, NULL, NULL)) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = "vkAllocateDescriptorSets failed";
        break;
      }
      if (cur_pso->immediate_size > 0u) {
        uint32_t s = cur_pso->immediate_slot;
        uint8_t imm_pc[KIDO_AIR2_MAX_IMMEDIATE_BYTES];
        const uint8_t *bmapped = NULL;
        uint64_t blen = 0ULL;
        uint64_t boff = 0ULL;
        bool bdirty = false;
        if (!bound_is_bytes[s] && bound_buf_idx[s] >= 0 &&
            (size_t)bound_buf_idx[s] < w->buffers_cap && w->buffers[bound_buf_idx[s]].active) {
          const vk_buffer_t *b = &w->buffers[bound_buf_idx[s]];
          bmapped = buf_cpu_read_ptr(w, b);
          blen = b->aligned_len;
          boff = bound_off[s];
          bdirty = b->gpu_dirty;
        }
        if (!kido_vk_pack_immediate_push_data(
                cur_pso->immediate_size, w->props.limits.maxPushConstantsSize, bound_is_bytes[s],
                bound_bytes_src[s], bound_bytes_len[s], bmapped, blen, boff, bdirty, imm_pc,
                sizeof(imm_pc))) {
          bad = true;
          gpu_fatal = did_intermediate_flush;
          bad_reason = "failed to pack compute immediate push constants";
          break;
        }
        vkCmdPushConstants(cmd_buf, cur_pso->pipe_layout, VK_SHADER_STAGE_COMPUTE_BIT, 0,
                           cur_pso->immediate_size, imm_pc);
      } else {
        uint32_t ptr_pc[32] = {0};
        for (uint32_t s = 0; s < 16u; s++) {
          if (bound_is_bytes[s]) {
            ptr_pc[s] = KMTL_PTR_TAG_BYTES | s;
            ptr_pc[16u + s] = 0u;
          } else if (bound_buf_idx[s] >= 0) {
            ptr_pc[s] = (uint32_t)w->buffers[bound_buf_idx[s]].handle;
            ptr_pc[16u + s] = (uint32_t)bound_off[s];
          }
        }
        vkCmdPushConstants(cmd_buf, cur_pso->pipe_layout, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(ptr_pc), ptr_pc);
      }
      vkCmdBindPipeline(cmd_buf, VK_PIPELINE_BIND_POINT_COMPUTE, pipe);
      vkCmdDispatchIndirect(cmd_buf, w->buffers[ibidx].buffer, c.offset);
      chunk_dispatches++;
      if (KMTL_INDIRECT_WG_ESTIMATE <= UINT64_MAX - chunk_workgroups) {
        chunk_workgroups += KMTL_INDIRECT_WG_ESTIMATE;
      } else {
        chunk_workgroups = UINT64_MAX;
      }
      any_gpu_cmd = true;
      break;
    }

    case KMTL_CMD_MEMORY_BARRIER:
      /* Advance encoder epoch so subsequent concurrent dispatches sync any reused resources. */
      cur_enc_id++;
      break;

    case KMTL_CMD_BLIT_COPY_BUFFER: {
      struct kmtl_cmd_blit_copy c;
      memcpy(&c, rec, sizeof(c));
      if (c.size > 0) {
        ptrdiff_t sidx = find_buffer_idx(w, c.src_handle, req->client_id);
        ptrdiff_t didx = find_buffer_idx(w, c.dst_handle, req->client_id);
        vk_barrier_batch_t bb; vk_barrier_batch_init(&bb);
        if (sidx == didx) {
          vk_barrier_buf_access(w, cmd_buf, &bb, &w->buffers[sidx],
                                VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                                VK_ACCESS_2_TRANSFER_READ_BIT | VK_ACCESS_2_TRANSFER_WRITE_BIT,
                                true, cur_enc_id, false);
        } else {
          vk_barrier_buf_access(w, cmd_buf, &bb, &w->buffers[sidx],
                                VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                                VK_ACCESS_2_TRANSFER_READ_BIT,
                                false, cur_enc_id, false);
          vk_barrier_buf_access(w, cmd_buf, &bb, &w->buffers[didx],
                                VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                                VK_ACCESS_2_TRANSFER_WRITE_BIT,
                                true, cur_enc_id, false);
        }
        vk_barrier_batch_flush(w, cmd_buf, &bb);
        VkBufferCopy region = {.srcOffset = c.src_offset, .dstOffset = c.dst_offset, .size = c.size};
        vkCmdCopyBuffer(cmd_buf, w->buffers[sidx].buffer, w->buffers[didx].buffer, 1, &region);
        kido_vk_align_cache_invalidate_handle(&slot->align_cache, c.dst_handle);
        any_gpu_cmd = true;
      }
      break;
    }

    case KMTL_CMD_BLIT_FILL_BUFFER: {
      struct kmtl_cmd_blit_fill c;
      memcpy(&c, rec, sizeof(c));
      if (c.size > 0) {
        ptrdiff_t didx = find_buffer_idx(w, c.dst_handle, req->client_id);
        kido_vk_align_cache_invalidate_handle(&slot->align_cache, c.dst_handle);
        if ((c.offset & 3ULL) == 0 && (c.size & 3ULL) == 0) {
          vk_barrier_batch_t bb; vk_barrier_batch_init(&bb);
          vk_barrier_buf_access(w, cmd_buf, &bb, &w->buffers[didx],
                                VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                                VK_ACCESS_2_TRANSFER_WRITE_BIT,
                                true, cur_enc_id, false);
          vk_barrier_batch_flush(w, cmd_buf, &bb);
          uint32_t v32 = (uint32_t)c.value * 0x01010101u;
          vkCmdFillBuffer(cmd_buf, w->buffers[didx].buffer, c.offset, c.size, v32);
          any_gpu_cmd = true;
        } else {
          if (!slot_ensure_staging(w, slot)) {
            bad = true;
            bad_status = KMTL_ERR_NOMEM;
            gpu_fatal = did_intermediate_flush;
            bad_reason = "failed to allocate slot staging buffer";
            break;
          }
          vk_barrier_batch_t bb; vk_barrier_batch_init(&bb);
          vk_barrier_buf_access(w, cmd_buf, &bb, &w->buffers[didx],
                                VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                                VK_ACCESS_2_TRANSFER_WRITE_BIT,
                                true, cur_enc_id, false);
          vk_barrier_batch_flush(w, cmd_buf, &bb);
          uint64_t remaining = c.size;
          uint64_t dst_off = c.offset;
          while (remaining > 0) {
            uint64_t off = align_up(staging_cursor, 4);
            if (off >= w->slot_staging_bytes) {
              if (!any_gpu_cmd) {
                staging_cursor = 0;
              } else if (!flush_commit_chunk(w, slot,
                                             bound_is_bytes, bound_bytes_src, bound_bytes_off, bound_bytes_len,
                                             &staging_cursor, &chunk_dispatches, &chunk_workgroups,
                                             &any_gpu_cmd, &did_intermediate_flush, &first_submit_ns, &use_ts,
                                             &submitted_pending)) {
                bad = true;
                gpu_fatal = true;
                bad_reason = "intermediate command buffer chunk flush failed";
                break;
              }
              vk_barrier_batch_t rbb;
              vk_barrier_batch_init(&rbb);
              vk_barrier_buf_access(w, cmd_buf, &rbb, &w->buffers[didx],
                                    VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                                    VK_ACCESS_2_TRANSFER_WRITE_BIT,
                                    true, cur_enc_id, false);
              vk_barrier_batch_flush(w, cmd_buf, &rbb);
              off = align_up(staging_cursor, 4);
              if (off >= w->slot_staging_bytes) {
                bad = true;
                gpu_fatal = did_intermediate_flush;
                bad_reason = "staging full for unaligned fill";
                break;
              }
            }
            uint64_t chunk = w->slot_staging_bytes - off;
            if (chunk > remaining) chunk = remaining;
            memset(slot->staging_ptr + off, c.value, (size_t)chunk);
            VkBufferCopy r = {.srcOffset = off, .dstOffset = dst_off, .size = chunk};
            vkCmdCopyBuffer(cmd_buf, slot->staging_buf, w->buffers[didx].buffer, 1, &r);
            staging_cursor = off + chunk;
            slot_note_staging_write(slot, staging_cursor);
            dst_off += chunk;
            remaining -= chunk;
            any_gpu_cmd = true;
          }
        }
      }
      break;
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
      bool is_b2t = (hdr.op == KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE);
      if (is_b2t && tex->sw_bc_mtl_fmt != 0u) {
        /* Software-decoded BC buffer-to-texture copy: wait for any prior GPU writes to buf,
           decode BC blocks into slot staging buffer in bounded row slabs, and copy to image. */
        bool did_sync_here = false;
        (void)did_sync_here;
        if (buf->inflight_write_refs > 0u) {
          if (!drain_all_inflight(w)) {
            bad = true;
            gpu_fatal = true;
            bad_reason = "software BC blit buffer drain failed";
            break;
          }
          buf = &w->buffers[bidx];
          tex = &w->textures[tidx];
          did_sync_here = true;
        }
        if (any_gpu_cmd || buf->gpu_dirty) {
          if (!flush_commit_chunk(w, slot,
                                  bound_is_bytes, bound_bytes_src, bound_bytes_off, bound_bytes_len,
                                  &staging_cursor, &chunk_dispatches, &chunk_workgroups,
                                  &any_gpu_cmd, &did_intermediate_flush, &first_submit_ns, &use_ts,
                                  &submitted_pending)) {
            bad = true;
            gpu_fatal = true;
            bad_reason = "software BC blit pre-flush failed";
            break;
          }
          did_sync_here = true;
        }
        const uint8_t *src_base = buf->mapped ? (const uint8_t *)buf->mapped
                                              : (w->shm_base ? (w->shm_base + buf->shm_offset) : NULL);
        if (!src_base) {
          bad = true;
          bad_reason = "software BC blit source buffer is not host accessible";
          break;
        }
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
          bad = true;
          bad_reason = "software BC blit bounds overflow";
          break;
        }
        uint64_t dec_row = (uint64_t)c.w * dec_px_b;
        if (dec_row > UINT64_MAX / 4ULL) {
          bad = true;
          bad_reason = "software BC blit decoded row overflow";
          break;
        }
        uint64_t dec_brow_bytes = dec_row * 4ULL;
        if (!slot_ensure_staging(w, slot)) {
          bad = true;
          bad_status = KMTL_ERR_NOMEM;
          gpu_fatal = did_intermediate_flush;
          bad_reason = "failed to allocate slot staging buffer for software BC blit";
          break;
        }
        if (dec_brow_bytes > w->slot_staging_bytes) {
          bad = true;
          bad_status = KMTL_ERR_NOMEM;
          gpu_fatal = did_intermediate_flush;
          bad_reason = "software BC blit row slab exceeds staging capacity";
          break;
        }
#if defined(__aarch64__)
        if (!buf->mapped && !w->dma_coherent && (did_sync_here || buf->gpu_dirty)) {
          arm64_flush_poc_parallel(w, src_base + c.buf_offset, (size_t)bc_span, true);
        }
#else
        if (buf->is_dmabuf) {
          dmabuf_sync(buf->dmabuf_fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
        }
#endif
        const uint8_t *bc_src = src_base + c.buf_offset;
        uint64_t bc_avail = buf->aligned_len - c.buf_offset;
        if (backing_region_covers_full_mip(tex->backing, abs_mip, c.ox, c.oy, c.oz, c.w, c.h, c.d,
                                           abs_slice, 1u, aspect)) {
          tex->backing->needs_clear_mip_mask &= ~(1u << abs_mip);
        } else if (!cmd_ensure_backing_cleared(w, cmd_buf, tex->backing, abs_mip, 1u, slot)) {
          bad = true;
          gpu_fatal = did_intermediate_flush || w->aux_gpu_fault;
          bad_reason = "deferred texture clear failed before software BC blit";
          break;
        }
        cmd_transition_image(w, cmd_buf, tex->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
        for (uint32_t z = 0u; z < c.d && !bad; z++) {
          uint64_t z_off = (uint64_t)z * bc_bpi;
          for (uint64_t brow = 0ULL; brow < bh && !bad; ) {
            uint64_t off = align_up(staging_cursor, 16ULL);
            uint64_t avail_stg = (off < w->slot_staging_bytes) ? (w->slot_staging_bytes - off) : 0ULL;
            uint64_t max_brows = avail_stg / dec_brow_bytes;
            if (max_brows == 0ULL) {
              if (!any_gpu_cmd) {
                staging_cursor = 0ULL;
              } else if (!flush_commit_chunk(w, slot,
                                             bound_is_bytes, bound_bytes_src, bound_bytes_off, bound_bytes_len,
                                             &staging_cursor, &chunk_dispatches, &chunk_workgroups,
                                             &any_gpu_cmd, &did_intermediate_flush, &first_submit_ns, &use_ts,
                                             &submitted_pending)) {
                bad = true;
                gpu_fatal = true;
                bad_reason = "software BC blit staging chunk flush failed";
                break;
              }
              cmd_transition_image(w, cmd_buf, tex->backing, abs_mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
              off = align_up(staging_cursor, 16ULL);
              avail_stg = (off < w->slot_staging_bytes) ? (w->slot_staging_bytes - off) : 0ULL;
              max_brows = avail_stg / dec_brow_bytes;
              if (max_brows == 0ULL) {
                bad = true;
                gpu_fatal = did_intermediate_flush;
                bad_reason = "software BC blit staging buffer exhausted";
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
              bad = true;
              gpu_fatal = did_intermediate_flush;
              bad_reason = "software BC decode failed during buffer-to-texture blit";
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
            staging_cursor = off + slab_bytes;
            slot_note_staging_write(slot, staging_cursor);
            any_gpu_cmd = true;
            brow += cbr;
          }
        }
#if !defined(__aarch64__)
        if (buf->is_dmabuf) {
          dmabuf_sync(buf->dmabuf_fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
        }
#endif
        if (!bad) {
          /* Leave in TRANSFER_DST_OPTIMAL; next consumer transitions directly with exact stage. */
        }
        break;
      }
      VkImageLayout xfer_layout = is_b2t ? VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL
                                         : VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
      if (is_b2t && backing_region_covers_full_mip(tex->backing, abs_mip, c.ox, c.oy, c.oz, c.w, c.h,
                                                   c.d, abs_slice, 1u, aspect)) {
        tex->backing->needs_clear_mip_mask &= ~(1u << abs_mip);
      } else if (!cmd_ensure_backing_cleared(w, cmd_buf, tex->backing, abs_mip, 1u, slot)) {
        bad = true;
        gpu_fatal = did_intermediate_flush || w->aux_gpu_fault;
        bad_reason = "deferred texture clear failed before buffer-texture blit";
        break;
      }
      {
        vk_barrier_batch_t bb; vk_barrier_batch_init(&bb);
        vk_barrier_buf_access(w, cmd_buf, &bb, buf, VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                              is_b2t ? VK_ACCESS_2_TRANSFER_READ_BIT : VK_ACCESS_2_TRANSFER_WRITE_BIT,
                              !is_b2t, cur_enc_id, false);
        vk_barrier_image_access(w, cmd_buf, &bb, tex->backing, abs_mip, 1u, xfer_layout,
                                VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                                is_b2t ? VK_ACCESS_2_TRANSFER_WRITE_BIT : VK_ACCESS_2_TRANSFER_READ_BIT,
                                is_b2t, cur_enc_id, false);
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
      any_gpu_cmd = true;
      /* Mask undefined top 8 bits of D24_UNORM_S8_UINT depth readbacks before guest exposure. */
      if (!is_b2t && tex->backing->vk_format == VK_FORMAT_D24_UNORM_S8_UINT &&
          aspect == VK_IMAGE_ASPECT_DEPTH_BIT) {
        if (!flush_commit_chunk(w, slot,
                                bound_is_bytes, bound_bytes_src, bound_bytes_off, bound_bytes_len,
                                &staging_cursor, &chunk_dispatches, &chunk_workgroups,
                                &any_gpu_cmd, &did_intermediate_flush, &first_submit_ns, &use_ts,
                                &submitted_pending)) {
          bad = true;
          gpu_fatal = true;
          bad_reason = "D24S8 depth blit mask flush failed";
          break;
        }
        uint8_t *dst_base = buf->mapped ? (uint8_t *)buf->mapped
                                        : (w->shm_base ? (w->shm_base + buf->shm_offset) : NULL);
        if (dst_base) {
          uint64_t row_bytes = (uint64_t)c.w * 4ULL;
          uint64_t bpr = c.bytes_per_row ? c.bytes_per_row : row_bytes;
          uint64_t bpi = c.bytes_per_image ? c.bytes_per_image : (bpr * (uint64_t)c.h);
#if defined(__aarch64__)
          if (!buf->mapped && !w->dma_coherent) {
            uint64_t span = (c.d > 1u ? (uint64_t)(c.d - 1u) * bpi : 0ULL) +
                            (c.h > 1u ? (uint64_t)(c.h - 1u) * bpr : 0ULL) + row_bytes;
            arm64_flush_poc_parallel(w, dst_base + c.buf_offset, (size_t)span, true);
          }
#endif
          for (uint32_t z = 0u; z < c.d; z++) {
            uint64_t zoff = c.buf_offset + (uint64_t)z * bpi;
            for (uint32_t y = 0u; y < c.h; y++) {
              uint8_t *rp_row = dst_base + zoff + (uint64_t)y * bpr;
              for (uint64_t xo = 0ULL; xo + 4ULL <= row_bytes; xo += 4ULL) {
                uint32_t px = 0u;
                memcpy(&px, rp_row + xo, 4u);
                px &= 0x00FFFFFFu;
                memcpy(rp_row + xo, &px, 4u);
              }
            }
          }
#if defined(__aarch64__)
          if (!buf->mapped && !w->dma_coherent) {
            uint64_t span = (c.d > 1u ? (uint64_t)(c.d - 1u) * bpi : 0ULL) +
                            (c.h > 1u ? (uint64_t)(c.h - 1u) * bpr : 0ULL) + row_bytes;
            arm64_flush_poc_parallel(w, dst_base + c.buf_offset, (size_t)span, false);
          }
#endif
        }
      }
      break;
    }

    case KMTL_CMD_BLIT_COPY_TEXTURE_TO_TEXTURE: {
      struct kmtl_cmd_blit_tex_tex c;
      memcpy(&c, rec, sizeof(c));
      vk_texture_t *src = &w->textures[find_texture_idx(w, c.src_handle, req->client_id)];
      vk_texture_t *dst = &w->textures[find_texture_idx(w, c.dst_handle, req->client_id)];
      uint32_t abs_smip = src->base_level + c.src_level;
      uint32_t abs_dmip = dst->base_level + c.dst_level;
      uint32_t abs_sslice = (src->mtl_texture_type == 7u) ? 0u : (src->base_slice + c.src_slice);
      uint32_t abs_dslice = (dst->mtl_texture_type == 7u) ? 0u : (dst->base_slice + c.dst_slice);
      if (!cmd_ensure_backing_cleared(w, cmd_buf, src->backing, abs_smip, 1u, slot)) {
        bad = true;
        gpu_fatal = did_intermediate_flush || w->aux_gpu_fault;
        bad_reason = "deferred texture clear failed before texture-to-texture copy";
        break;
      }
      if ((src->backing != dst->backing || abs_smip != abs_dmip) &&
          backing_region_covers_full_mip(dst->backing, abs_dmip, c.dst_x, c.dst_y, c.dst_z,
                                         c.w, c.h, c.d, abs_dslice, 1u, dst->pixfmt.aspect_mask)) {
        dst->backing->needs_clear_mip_mask &= ~(1u << abs_dmip);
      } else if (!cmd_ensure_backing_cleared(w, cmd_buf, dst->backing, abs_dmip, 1u, slot)) {
        bad = true;
        gpu_fatal = did_intermediate_flush || w->aux_gpu_fault;
        bad_reason = "deferred texture clear failed for destination texture copy";
        break;
      }
      VkImageLayout src_l = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
      VkImageLayout dst_l = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
      {
        vk_barrier_batch_t bb; vk_barrier_batch_init(&bb);
        if (src->backing == dst->backing && abs_smip == abs_dmip) {
          src_l = VK_IMAGE_LAYOUT_GENERAL;
          dst_l = VK_IMAGE_LAYOUT_GENERAL;
          vk_barrier_image_access(w, cmd_buf, &bb, src->backing, abs_smip, 1u, VK_IMAGE_LAYOUT_GENERAL,
                                  VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                                  VK_ACCESS_2_TRANSFER_READ_BIT | VK_ACCESS_2_TRANSFER_WRITE_BIT,
                                  true, cur_enc_id, false);
        } else {
          vk_barrier_image_access(w, cmd_buf, &bb, src->backing, abs_smip, 1u, src_l,
                                  VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_READ_BIT,
                                  false, cur_enc_id, false);
          vk_barrier_image_access(w, cmd_buf, &bb, dst->backing, abs_dmip, 1u, dst_l,
                                  VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                                  true, cur_enc_id, false);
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
      any_gpu_cmd = true;
      break;
    }

    case KMTL_CMD_BLIT_GENERATE_MIPMAPS: {
      struct kmtl_cmd_blit_gen_mipmaps c;
      memcpy(&c, rec, sizeof(c));
      vk_texture_t *tex = &w->textures[find_texture_idx(w, c.tex_handle, req->client_id)];
      if (tex->mip_levels > 1u) {
        if (!cmd_ensure_backing_cleared(w, cmd_buf, tex->backing, tex->base_level, 1u, slot)) {
          bad = true;
          gpu_fatal = did_intermediate_flush || w->aux_gpu_fault;
          bad_reason = "deferred texture clear failed before generateMipmaps";
          break;
        }
        VkFilter filt = tex->can_linear_blit ? VK_FILTER_LINEAR : VK_FILTER_NEAREST;
        uint32_t layer_base = (tex->mtl_texture_type == 7u) ? 0u : tex->base_slice;
        uint32_t layer_cnt = (tex->mtl_texture_type == 7u) ? 1u : tex->total_slices;
        bool full_layers = (tex->backing->img_type == VK_IMAGE_TYPE_3D) ||
                           (layer_base == 0u && layer_cnt == tex->backing->array_layers);
        for (uint32_t m = 1u; m < tex->mip_levels && !bad; m++) {
          uint32_t smip = tex->base_level + m - 1u;
          uint32_t dmip = tex->base_level + m;
          if (full_layers) {
            tex->backing->needs_clear_mip_mask &= ~(1u << dmip);
          } else if (!cmd_ensure_backing_cleared(w, cmd_buf, tex->backing, dmip, 1u, slot)) {
            bad = true;
            gpu_fatal = did_intermediate_flush || w->aux_gpu_fault;
            bad_reason = "deferred texture clear failed during generateMipmaps";
            break;
          }
          {
            vk_barrier_batch_t bb; vk_barrier_batch_init(&bb);
            vk_barrier_image_access(w, cmd_buf, &bb, tex->backing, smip, 1u,
                                    VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                                    VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_READ_BIT,
                                    false, cur_enc_id, false);
            vk_barrier_image_access(w, cmd_buf, &bb, tex->backing, dmip, 1u,
                                    VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                                    VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                                    true, cur_enc_id, false);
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
        any_gpu_cmd = true;
      }
      break;
    }

    case KMTL_CMD_BEGIN_RENDER_PASS: {
      /* Compute cumulative setBytes + unaligned-buffer staging needed by this render pass so we flush before beginRendering. */
      uint64_t rp_need_stage = 0ULL;
      {
        size_t sscan = pos;
        bool rp_has_unaligned = false;
        while (sscan < stream_len) {
          struct kmtl_cmd_hdr sh;
          memcpy(&sh, stream + sscan, sizeof(sh));
          const uint8_t *srec = stream + sscan;
          sscan += sh.size;
          if (sh.op == KMTL_CMD_END_ENCODER) break;
          if (sh.op == KMTL_CMD_SET_VERTEX_BYTES || sh.op == KMTL_CMD_SET_FRAGMENT_BYTES) {
            struct kmtl_cmd_set_bytes sb;
            memcpy(&sb, srec, sizeof(sb));
            rp_need_stage = align_up(rp_need_stage, g_bytes_align) + sb.length;
          } else if (sh.op == KMTL_CMD_SET_VERTEX_BUFFER || sh.op == KMTL_CMD_SET_FRAGMENT_BUFFER) {
            struct kmtl_cmd_set_buffer sb;
            memcpy(&sb, srec, sizeof(sb));
            if (sb.buf_handle != 0ULL && w->staging_align > 1ULL &&
                (sb.offset % w->staging_align) != 0ULL) {
              rp_has_unaligned = true;
            }
          } else if (sh.op == KMTL_CMD_SET_VERTEX_BUFFER_OFFSET ||
                     sh.op == KMTL_CMD_SET_FRAGMENT_BUFFER_OFFSET) {
            struct kmtl_cmd_set_buffer_offset sb;
            memcpy(&sb, srec, sizeof(sb));
            if (w->staging_align > 1ULL && (sb.offset % w->staging_align) != 0ULL) {
              rp_has_unaligned = true;
            }
          }
        }
        if (rp_has_unaligned) {
          rp_need_stage = align_up(rp_need_stage, g_bytes_align) + 3ULL * KIDO_VK_ALIGN_WIN_MAX;
        }
      }
      uint64_t aligned_cur = align_up(staging_cursor, g_bytes_align);
      bool stage_tight = (staging_cursor >= w->slot_staging_bytes / 2u) ||
                         (rp_need_stage > 0ULL &&
                          (aligned_cur > w->slot_staging_bytes ||
                           rp_need_stage > w->slot_staging_bytes - aligned_cur));
      /* Flush before starting a render pass if staging budget is tight or small-GPU chunk cap reached. */
      bool split_rp = stage_tight ||
                      (w->max_chunk_dispatches > 0 && chunk_dispatches >= w->max_chunk_dispatches);
      if (any_gpu_cmd && split_rp) {
        if (!flush_commit_chunk(w, slot,
                                bound_is_bytes, bound_bytes_src, bound_bytes_off, bound_bytes_len,
                                &staging_cursor, &chunk_dispatches, &chunk_workgroups,
                                &any_gpu_cmd, &did_intermediate_flush, &first_submit_ns, &use_ts,
                                &submitted_pending)) {
          bad = true;
          gpu_fatal = true;
          bad_reason = "intermediate command buffer chunk flush failed";
          break;
        }
      } else if (!any_gpu_cmd && stage_tight) {
        /* No prior GPU commands reference earlier setBytes staging (e.g. empty compute encoder). */
        slot_scrub_staging(w, slot);
        staging_cursor = 0ULL;
      }
      cur_enc_id++;

      struct kmtl_cmd_begin_render_pass rp;
      memcpy(&rp, rec, sizeof(rp));
      const uint8_t *ca_ptr = rec + sizeof(rp);

      /* Collect render pass attachment backings so lookahead transitions never conflict with them. */
      vk_image_backing_t *att_bks[KMTL_MAX_COLOR_ATTACHMENTS * 2u + 4u];
      uint32_t att_mips[KMTL_MAX_COLOR_ATTACHMENTS * 2u + 4u];
      uint32_t n_att_bks = 0;

      uint32_t rt_w = rp.rt_width, rt_h = rp.rt_height;
      uint32_t eff_color_count = 0;
      struct kmtl_rp_color_attach cas[KMTL_MAX_COLOR_ATTACHMENTS];
      for (uint32_t i = 0; i < rp.color_count; i++) {
        memcpy(&cas[i], ca_ptr + (size_t)i * sizeof(cas[i]), sizeof(cas[i]));
        if (cas[i].tex_handle != 0) {
          eff_color_count = i + 1u;
          vk_texture_t *t = find_texture(w, cas[i].tex_handle, req->client_id);
          if (t && t->backing) {
            uint32_t mw = t->width >> cas[i].level; if (!mw) mw = 1;
            uint32_t mh = t->height >> cas[i].level; if (!mh) mh = 1;
            if (rt_w == 0) rt_w = mw;
            if (rt_h == 0) rt_h = mh;
            att_bks[n_att_bks] = t->backing;
            att_mips[n_att_bks++] = t->base_level + cas[i].level;
          }
          if (cas[i].resolve_tex_handle != 0) {
            vk_texture_t *rt = find_texture(w, cas[i].resolve_tex_handle, req->client_id);
            if (rt && rt->backing) {
              att_bks[n_att_bks] = rt->backing;
              att_mips[n_att_bks++] = rt->base_level + cas[i].resolve_level;
            }
          }
        }
      }
      if (rp.depth.tex_handle != 0) {
        vk_texture_t *dt = find_texture(w, rp.depth.tex_handle, req->client_id);
        if (dt && dt->backing) {
          uint32_t mw = dt->width >> rp.depth.level; if (!mw) mw = 1;
          uint32_t mh = dt->height >> rp.depth.level; if (!mh) mh = 1;
          if (rt_w == 0) rt_w = mw;
          if (rt_h == 0) rt_h = mh;
          att_bks[n_att_bks] = dt->backing;
          att_mips[n_att_bks++] = dt->base_level + rp.depth.level;
        }
        if (rp.depth.resolve_tex_handle != 0) {
          vk_texture_t *rt = find_texture(w, rp.depth.resolve_tex_handle, req->client_id);
          if (rt && rt->backing) {
            att_bks[n_att_bks] = rt->backing;
            att_mips[n_att_bks++] = rt->base_level + rp.depth.resolve_level;
          }
        }
      }
      if (rp.stencil.tex_handle != 0) {
        vk_texture_t *st = find_texture(w, rp.stencil.tex_handle, req->client_id);
        if (st && st->backing) {
          uint32_t mw = st->width >> rp.stencil.level; if (!mw) mw = 1;
          uint32_t mh = st->height >> rp.stencil.level; if (!mh) mh = 1;
          if (rt_w == 0) rt_w = mw;
          if (rt_h == 0) rt_h = mh;
          att_bks[n_att_bks] = st->backing;
          att_mips[n_att_bks++] = st->base_level + rp.stencil.level;
        }
        if (rp.stencil.resolve_tex_handle != 0) {
          vk_texture_t *rt = find_texture(w, rp.stencil.resolve_tex_handle, req->client_id);
          if (rt && rt->backing) {
            att_bks[n_att_bks] = rt->backing;
            att_mips[n_att_bks++] = rt->base_level + rp.stencil.resolve_level;
          }
        }
      }

      /* Look ahead to matching END_ENCODER: collect narrow per-stage barriers for all sampled/storage
         textures and buffers used in this pass, detect framebuffer fetch & occlusion queries, and
         ensure eff_color_count covers any pipeline bound in this pass (up to rp.color_count). */
      uint32_t rp_input_att_mask = 0u;
      bool rp_uses_occ_query = false;
      vk_barrier_batch_t rp_batch;
      vk_barrier_batch_init(&rp_batch);
      {
        size_t scan = pos;
        uint32_t storage_mask[2] = {0u, 0u};
        uint32_t vtx_in_buf_mask = 0u;
        uint32_t buf_read_mask[2] = {0u, 0u};
        uint32_t buf_write_mask[2] = {0u, 0u};
        while (scan < stream_len) {
          struct kmtl_cmd_hdr sh;
          memcpy(&sh, stream + scan, sizeof(sh));
          const uint8_t *srec = stream + scan;
          scan += sh.size;
          if (sh.op == KMTL_CMD_END_ENCODER) break;
          if (sh.op == KMTL_CMD_SET_VISIBILITY_RESULT_MODE) {
            rp_uses_occ_query = true;
          } else if (sh.op == KMTL_CMD_SET_RENDER_PIPELINE) {
            struct kmtl_cmd_set_state c;
            memcpy(&c, srec, sizeof(c));
            vk_render_pipeline_t *rp_scan = find_render_pipeline(w, c.state_handle, req->client_id);
            if (rp_scan) {
              if (rp_scan->color_count > eff_color_count && rp_scan->color_count <= rp.color_count) {
                eff_color_count = rp_scan->color_count;
              }
              vtx_in_buf_mask |= rp_scan->vtx_input_buf_mask;
              storage_mask[0] |= rp_scan->vtx_spv.storage_tex_mask[0];
              for (uint32_t bi = 0u; bi < rp_scan->vtx_spv.num_bindings; bi++) {
                const kido_spv_binding_t *bd = &rp_scan->vtx_spv.bindings[bi];
                if (bd->set == 0u && bd->binding < KMTL_MAX_BUFFER_SLOTS &&
                    (bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER ||
                     bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER)) {
                  buf_read_mask[0] |= (1u << bd->binding);
                  if (!bd->readonly) buf_write_mask[0] |= (1u << bd->binding);
                }
              }
              if (rp_scan->has_frag) {
                storage_mask[1] |= rp_scan->frag_spv.storage_tex_mask[1];
                rp_input_att_mask |= rp_scan->frag_spv.input_att_mask;
                for (uint32_t bi = 0u; bi < rp_scan->frag_spv.num_bindings; bi++) {
                  const kido_spv_binding_t *bd = &rp_scan->frag_spv.bindings[bi];
                  if (bd->set == 1u && bd->binding < KMTL_MAX_BUFFER_SLOTS &&
                      (bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER ||
                       bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER)) {
                    buf_read_mask[1] |= (1u << bd->binding);
                    if (!bd->readonly) buf_write_mask[1] |= (1u << bd->binding);
                  }
                }
              }
            }
          }
        }
        rp_tex_sync_ent_t tex_ents[128];
        rp_buf_sync_ent_t buf_ents[128];
        uint32_t n_tex_ents = 0u;
        uint32_t n_buf_ents = 0u;
        scan = pos;
        while (scan < stream_len && !bad) {
          struct kmtl_cmd_hdr sh;
          memcpy(&sh, stream + scan, sizeof(sh));
          const uint8_t *srec = stream + scan;
          scan += sh.size;
          if (sh.op == KMTL_CMD_END_ENCODER) break;
          if (sh.op == KMTL_CMD_SET_VERTEX_TEXTURE || sh.op == KMTL_CMD_SET_FRAGMENT_TEXTURE) {
            struct kmtl_cmd_set_texture c;
            memcpy(&c, srec, sizeof(c));
            if (c.tex_handle == 0 || c.index >= KMTL_VK_MAX_GFX_TEXTURES) continue;
            vk_texture_t *t = find_texture(w, c.tex_handle, req->client_id);
            if (!t || !t->backing || t->last_touch_gen != touch_gen) continue;
            uint32_t st = (sh.op == KMTL_CMD_SET_FRAGMENT_TEXTURE) ? 1u : 0u;
            bool is_stor = ((storage_mask[st] & (1u << c.index)) != 0u);
            VkImageLayout want = is_stor ? VK_IMAGE_LAYOUT_GENERAL : VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
            VkPipelineStageFlags2 dst_stage =
                (st == 1u) ? VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT
                           : VK_PIPELINE_STAGE_2_VERTEX_SHADER_BIT;
            VkAccessFlags2 dst_access =
                is_stor ? (VK_ACCESS_2_SHADER_STORAGE_READ_BIT | VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT)
                        : VK_ACCESS_2_SHADER_SAMPLED_READ_BIT;
            for (uint32_t m = 0; m < t->mip_levels; m++) {
              uint32_t amip = t->base_level + m;
              bool is_att = false;
              for (uint32_t a = 0; a < n_att_bks; a++) {
                if (att_bks[a] == t->backing && att_mips[a] == amip) { is_att = true; break; }
              }
              if (!is_att) {
                if (!cmd_ensure_backing_cleared(w, cmd_buf, t->backing, amip, 1u, slot)) {
                  bad = true;
                  gpu_fatal = did_intermediate_flush || w->aux_gpu_fault;
                  bad_reason = "deferred texture clear failed before render pass";
                  break;
                }
                rp_accum_tex_sync(w, cmd_buf, &rp_batch, tex_ents, &n_tex_ents, 128u,
                                  t->backing, amip, want, dst_stage, dst_access, is_stor, cur_enc_id);
              }
            }
          } else if (sh.op == KMTL_CMD_SET_VERTEX_BUFFER || sh.op == KMTL_CMD_SET_FRAGMENT_BUFFER) {
            struct kmtl_cmd_set_buffer c;
            memcpy(&c, srec, sizeof(c));
            if (c.buf_handle == 0ULL || c.index >= KMTL_MAX_BUFFER_SLOTS) continue;
            ptrdiff_t bidx = find_buffer_idx(w, c.buf_handle, req->client_id);
            if (bidx < 0) continue;
            uint32_t st = (sh.op == KMTL_CMD_SET_FRAGMENT_BUFFER) ? 1u : 0u;
            VkPipelineStageFlags2 bstage = 0ULL;
            VkAccessFlags2 bacc = 0ULL;
            bool bwr = false;
            if (st == 0u && (vtx_in_buf_mask & (1u << c.index))) {
              bstage |= VK_PIPELINE_STAGE_2_VERTEX_INPUT_BIT;
              bacc |= VK_ACCESS_2_VERTEX_ATTRIBUTE_READ_BIT;
            }
            if (buf_read_mask[st] & (1u << c.index)) {
              bstage |= (st == 1u) ? VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT
                                   : VK_PIPELINE_STAGE_2_VERTEX_SHADER_BIT;
              bacc |= VK_ACCESS_2_SHADER_READ_BIT;
            }
            if (buf_write_mask[st] & (1u << c.index)) {
              bstage |= (st == 1u) ? VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT
                                   : VK_PIPELINE_STAGE_2_VERTEX_SHADER_BIT;
              bacc |= VK_ACCESS_2_SHADER_WRITE_BIT;
              bwr = true;
            }
            if (bstage != 0ULL) {
              rp_accum_buf_sync(w, cmd_buf, &rp_batch, buf_ents, &n_buf_ents, 128u,
                                (size_t)bidx, bstage, bacc, bwr, cur_enc_id);
            }
          } else if (sh.op == KMTL_CMD_DRAW_INDEXED_PRIMITIVES) {
            struct kmtl_cmd_draw_indexed c;
            memcpy(&c, srec, sizeof(c));
            ptrdiff_t ibidx = find_buffer_idx(w, c.index_buf_handle, req->client_id);
            if (ibidx >= 0) {
              rp_accum_buf_sync(w, cmd_buf, &rp_batch, buf_ents, &n_buf_ents, 128u,
                                (size_t)ibidx, VK_PIPELINE_STAGE_2_VERTEX_INPUT_BIT,
                                VK_ACCESS_2_INDEX_READ_BIT, false, cur_enc_id);
            }
          } else if (sh.op == KMTL_CMD_DRAW_PRIMITIVES_INDIRECT) {
            struct kmtl_cmd_draw_indirect c;
            memcpy(&c, srec, sizeof(c));
            ptrdiff_t ibidx = find_buffer_idx(w, c.buf_handle, req->client_id);
            if (ibidx >= 0) {
              rp_accum_buf_sync(w, cmd_buf, &rp_batch, buf_ents, &n_buf_ents, 128u,
                                (size_t)ibidx, VK_PIPELINE_STAGE_2_DRAW_INDIRECT_BIT,
                                VK_ACCESS_2_INDIRECT_COMMAND_READ_BIT, false, cur_enc_id);
            }
          } else if (sh.op == KMTL_CMD_DRAW_INDEXED_PRIMITIVES_INDIRECT) {
            struct kmtl_cmd_draw_indexed_indirect c;
            memcpy(&c, srec, sizeof(c));
            ptrdiff_t idx_b = find_buffer_idx(w, c.index_buf_handle, req->client_id);
            ptrdiff_t ind_b = find_buffer_idx(w, c.indirect_buf_handle, req->client_id);
            if (idx_b >= 0) {
              rp_accum_buf_sync(w, cmd_buf, &rp_batch, buf_ents, &n_buf_ents, 128u,
                                (size_t)idx_b, VK_PIPELINE_STAGE_2_VERTEX_INPUT_BIT,
                                VK_ACCESS_2_INDEX_READ_BIT, false, cur_enc_id);
            }
            if (ind_b >= 0) {
              rp_accum_buf_sync(w, cmd_buf, &rp_batch, buf_ents, &n_buf_ents, 128u,
                                (size_t)ind_b, VK_PIPELINE_STAGE_2_DRAW_INDIRECT_BIT,
                                VK_ACCESS_2_INDIRECT_COMMAND_READ_BIT, false, cur_enc_id);
            }
          }
        }
        for (uint32_t i = 0u; i < n_tex_ents && !bad; i++) {
          vk_barrier_image_access(w, cmd_buf, &rp_batch, tex_ents[i].bk, tex_ents[i].mip, 1u,
                                  tex_ents[i].layout, tex_ents[i].stage, tex_ents[i].access,
                                  tex_ents[i].is_write, cur_enc_id, false);
        }
        for (uint32_t i = 0u; i < n_buf_ents && !bad; i++) {
          vk_barrier_buf_access(w, cmd_buf, &rp_batch, &w->buffers[buf_ents[i].bidx],
                                buf_ents[i].stage, buf_ents[i].access, buf_ents[i].is_write,
                                cur_enc_id, false);
        }
      }
      if (bad) break;

      if (rp_uses_occ_query && slot->occ_query_pool) {
        vkCmdResetQueryPool(cmd_buf, slot->occ_query_pool, 0u, KMTL_OCC_QUERY_CAP);
      }

      uint32_t layer_count = (rp.rt_array_length > 1u) ? rp.rt_array_length : 1u;
      bool rp_uses_fbfetch = (rp_input_att_mask != 0u);
      bool rp_use_legacy_rp = rp_uses_fbfetch && !w->has_dynamic_rendering_local_read;
      VkImageLayout color_att_layout =
          rp_uses_fbfetch
              ? (w->has_dynamic_rendering_local_read ? VK_IMAGE_LAYOUT_RENDERING_LOCAL_READ_KHR
                                                     : VK_IMAGE_LAYOUT_GENERAL)
              : VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;

      /* Build VkRenderingAttachmentInfo structs and transition all render pass attachments. */
      VkRenderingAttachmentInfo color_atts[KMTL_MAX_COLOR_ATTACHMENTS];
      VkImageView pass_color_views[KMTL_MAX_COLOR_ATTACHMENTS] = {0};
      VkImageLayout pass_color_layouts[KMTL_MAX_COLOR_ATTACHMENTS] = {0};
      VkFormat legacy_color_fmts[KMTL_MAX_COLOR_ATTACHMENTS];
      VkAttachmentLoadOp legacy_color_loads[KMTL_MAX_COLOR_ATTACHMENTS];
      VkAttachmentStoreOp legacy_color_stores[KMTL_MAX_COLOR_ATTACHMENTS];
      VkClearValue legacy_clears[KMTL_MAX_COLOR_ATTACHMENTS + 1u];
      VkImageView legacy_fb_views[KMTL_MAX_COLOR_ATTACHMENTS + 1u];
      uint32_t legacy_fb_count = 0u;
      uint32_t pass_sample_count = 1u;
      for (uint32_t i = 0; i < KMTL_MAX_COLOR_ATTACHMENTS; i++) {
        legacy_color_fmts[i] = VK_FORMAT_UNDEFINED;
        legacy_color_loads[i] = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
        legacy_color_stores[i] = VK_ATTACHMENT_STORE_OP_DONT_CARE;
      }
      for (uint32_t i = 0; i < eff_color_count && !bad; i++) {
        memset(&color_atts[i], 0, sizeof(color_atts[i]));
        color_atts[i].sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO;
        if (cas[i].tex_handle == 0) {
          color_atts[i].imageView = VK_NULL_HANDLE;
          continue;
        }
        vk_texture_t *t = find_texture(w, cas[i].tex_handle, req->client_id);
        pass_sample_count = t->sample_count;
        uint32_t amip = t->base_level + cas[i].level;
        uint32_t alayer = (t->mtl_texture_type == 7u) ? cas[i].depth_plane : (t->base_slice + cas[i].slice);
        VkAttachmentLoadOp lop = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
        VkAttachmentStoreOp sop = VK_ATTACHMENT_STORE_OP_STORE;
        bool wants_res = false;
        (void)kido_vk_map_load_op(cas[i].load_action, &lop);
        (void)kido_vk_map_store_op(cas[i].store_action, &sop, &wants_res);
        bool full_cov = backing_region_covers_full_mip(
            t->backing, amip, 0u, 0u, (t->mtl_texture_type == 7u) ? cas[i].depth_plane : 0u,
            rt_w, rt_h, (t->mtl_texture_type == 7u) ? layer_count : 1u,
            alayer, layer_count, VK_IMAGE_ASPECT_COLOR_BIT);
        if ((lop == VK_ATTACHMENT_LOAD_OP_CLEAR || lop == VK_ATTACHMENT_LOAD_OP_DONT_CARE) && full_cov) {
          t->backing->needs_clear_mip_mask &= ~(1u << amip);
        } else if (!cmd_ensure_backing_cleared(w, cmd_buf, t->backing, amip, 1u, slot)) {
          bad = true;
          gpu_fatal = did_intermediate_flush || w->aux_gpu_fault;
          bad_reason = "deferred clear failed for color attachment";
          break;
        }
        {
          VkPipelineStageFlags2 cstage = VK_PIPELINE_STAGE_2_COLOR_ATTACHMENT_OUTPUT_BIT;
          VkAccessFlags2 cacc = VK_ACCESS_2_COLOR_ATTACHMENT_READ_BIT | VK_ACCESS_2_COLOR_ATTACHMENT_WRITE_BIT;
          if (rp_uses_fbfetch) {
            cstage |= VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT;
            cacc |= VK_ACCESS_2_INPUT_ATTACHMENT_READ_BIT;
          }
          vk_barrier_image_access(w, cmd_buf, &rp_batch, t->backing, amip, 1u, color_att_layout,
                                  cstage, cacc, true, cur_enc_id, false);
        }
        VkImageView view = get_or_create_attachment_view(w, t, cas[i].level, cas[i].slice, cas[i].depth_plane,
                                                         layer_count, VK_IMAGE_ASPECT_COLOR_BIT, slot);
        if (view == VK_NULL_HANDLE) {
          bad = true;
          gpu_fatal = did_intermediate_flush;
          bad_reason = "failed creating color attachment view";
          break;
        }
        pass_color_views[i] = view;
        pass_color_layouts[i] = color_att_layout;

        color_atts[i].imageView = view;
        color_atts[i].imageLayout = color_att_layout;
        color_atts[i].loadOp = lop;
        color_atts[i].storeOp = sop;
        if (t->pixfmt.is_uint) {
          color_atts[i].clearValue.color.uint32[0] = clamp_clear_u32(cas[i].clear_r);
          color_atts[i].clearValue.color.uint32[1] = clamp_clear_u32(cas[i].clear_g);
          color_atts[i].clearValue.color.uint32[2] = clamp_clear_u32(cas[i].clear_b);
          color_atts[i].clearValue.color.uint32[3] = clamp_clear_u32(cas[i].clear_a);
        } else if (t->pixfmt.is_sint) {
          color_atts[i].clearValue.color.int32[0] = clamp_clear_i32(cas[i].clear_r);
          color_atts[i].clearValue.color.int32[1] = clamp_clear_i32(cas[i].clear_g);
          color_atts[i].clearValue.color.int32[2] = clamp_clear_i32(cas[i].clear_b);
          color_atts[i].clearValue.color.int32[3] = clamp_clear_i32(cas[i].clear_a);
        } else {
          color_atts[i].clearValue.color.float32[0] = clamp_clear_f32(cas[i].clear_r);
          color_atts[i].clearValue.color.float32[1] = clamp_clear_f32(cas[i].clear_g);
          color_atts[i].clearValue.color.float32[2] = clamp_clear_f32(cas[i].clear_b);
          color_atts[i].clearValue.color.float32[3] = clamp_clear_f32(cas[i].clear_a);
        }
        legacy_color_fmts[i] = t->pixfmt.vk_format;
        legacy_color_loads[i] = lop;
        legacy_color_stores[i] = sop;
        legacy_clears[legacy_fb_count] = color_atts[i].clearValue;
        legacy_fb_views[legacy_fb_count++] = view;
        if (wants_res && cas[i].resolve_tex_handle != 0 && t->sample_count > 1u) {
          vk_texture_t *rt = find_texture(w, cas[i].resolve_tex_handle, req->client_id);
          uint32_t rmip = rt->base_level + cas[i].resolve_level;
          uint32_t rlayer = (rt->mtl_texture_type == 7u) ? cas[i].resolve_depth_plane
                                                         : (rt->base_slice + cas[i].resolve_slice);
          if (backing_region_covers_full_mip(
                  rt->backing, rmip, 0u, 0u,
                  (rt->mtl_texture_type == 7u) ? cas[i].resolve_depth_plane : 0u,
                  rt_w, rt_h, (rt->mtl_texture_type == 7u) ? layer_count : 1u,
                  rlayer, layer_count, VK_IMAGE_ASPECT_COLOR_BIT)) {
            rt->backing->needs_clear_mip_mask &= ~(1u << rmip);
          } else if (!cmd_ensure_backing_cleared(w, cmd_buf, rt->backing, rmip, 1u, slot)) {
            bad = true;
            gpu_fatal = did_intermediate_flush || w->aux_gpu_fault;
            bad_reason = "deferred clear failed for color resolve attachment";
            break;
          }
          vk_barrier_image_access(w, cmd_buf, &rp_batch, rt->backing, rmip, 1u,
                                  VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL,
                                  VK_PIPELINE_STAGE_2_COLOR_ATTACHMENT_OUTPUT_BIT,
                                  VK_ACCESS_2_COLOR_ATTACHMENT_WRITE_BIT,
                                  true, cur_enc_id, false);
          VkImageView rview = get_or_create_attachment_view(w, rt, cas[i].resolve_level, cas[i].resolve_slice,
                                                            cas[i].resolve_depth_plane, layer_count,
                                                            VK_IMAGE_ASPECT_COLOR_BIT, slot);
          if (rview == VK_NULL_HANDLE) {
            bad = true;
            gpu_fatal = did_intermediate_flush;
            bad_reason = "failed creating resolve attachment view";
            break;
          }
          color_atts[i].resolveMode = VK_RESOLVE_MODE_AVERAGE_BIT;
          color_atts[i].resolveImageView = rview;
          color_atts[i].resolveImageLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;
        }
      }
      if (bad) break;

      VkRenderingAttachmentInfo depth_att = {.sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO};
      VkRenderingAttachmentInfo stencil_att = {.sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO};
      bool has_depth = (rp.depth.tex_handle != 0);
      bool has_stencil = (rp.stencil.tex_handle != 0);
      VkImageView shared_ds_view = VK_NULL_HANDLE;
      VkImageView shared_ds_res_view = VK_NULL_HANDLE;
      VkFormat legacy_depth_fmt = VK_FORMAT_UNDEFINED;
      VkFormat legacy_stencil_fmt = VK_FORMAT_UNDEFINED;
      VkAttachmentLoadOp legacy_depth_load = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
      VkAttachmentStoreOp legacy_depth_store = VK_ATTACHMENT_STORE_OP_DONT_CARE;
      VkAttachmentLoadOp legacy_stencil_load = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
      VkAttachmentStoreOp legacy_stencil_store = VK_ATTACHMENT_STORE_OP_DONT_CARE;
      VkResolveModeFlagBits chosen_depth_resolve = VK_RESOLVE_MODE_NONE;

      if (has_depth) {
        vk_texture_t *dt = find_texture(w, rp.depth.tex_handle, req->client_id);
        pass_sample_count = dt->sample_count;
        uint32_t amip = dt->base_level + rp.depth.level;
        uint32_t alayer = (dt->mtl_texture_type == 7u) ? rp.depth.depth_plane : (dt->base_slice + rp.depth.slice);
        VkAttachmentLoadOp lop = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
        VkAttachmentStoreOp sop = VK_ATTACHMENT_STORE_OP_DONT_CARE;
        bool wants_res = false;
        (void)kido_vk_map_load_op(rp.depth.load_action, &lop);
        (void)kido_vk_map_store_op(rp.depth.store_action, &sop, &wants_res);
        VkImageAspectFlags ds_cov = 0u;
        if (lop == VK_ATTACHMENT_LOAD_OP_CLEAR || lop == VK_ATTACHMENT_LOAD_OP_DONT_CARE) {
          ds_cov |= VK_IMAGE_ASPECT_DEPTH_BIT;
        }
        if (has_stencil && rp.stencil.tex_handle == rp.depth.tex_handle &&
            rp.stencil.level == rp.depth.level && rp.stencil.slice == rp.depth.slice &&
            rp.stencil.depth_plane == rp.depth.depth_plane) {
          VkAttachmentLoadOp slop = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
          (void)kido_vk_map_load_op(rp.stencil.load_action, &slop);
          if (slop == VK_ATTACHMENT_LOAD_OP_CLEAR || slop == VK_ATTACHMENT_LOAD_OP_DONT_CARE) {
            ds_cov |= VK_IMAGE_ASPECT_STENCIL_BIT;
          }
        }
        if (backing_region_covers_full_mip(
                dt->backing, amip, 0u, 0u, (dt->mtl_texture_type == 7u) ? rp.depth.depth_plane : 0u,
                rt_w, rt_h, (dt->mtl_texture_type == 7u) ? layer_count : 1u,
                alayer, layer_count, ds_cov)) {
          dt->backing->needs_clear_mip_mask &= ~(1u << amip);
        } else if (!cmd_ensure_backing_cleared(w, cmd_buf, dt->backing, amip, 1u, slot)) {
          bad = true;
          gpu_fatal = did_intermediate_flush || w->aux_gpu_fault;
          bad_reason = "deferred clear failed for depth attachment";
          break;
        }
        vk_barrier_image_access(w, cmd_buf, &rp_batch, dt->backing, amip, 1u,
                                VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
                                VK_PIPELINE_STAGE_2_EARLY_FRAGMENT_TESTS_BIT |
                                    VK_PIPELINE_STAGE_2_LATE_FRAGMENT_TESTS_BIT,
                                VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_READ_BIT |
                                    VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT,
                                true, cur_enc_id, false);
        VkImageView dview = get_or_create_attachment_view(w, dt, rp.depth.level, rp.depth.slice,
                                                          rp.depth.depth_plane, layer_count,
                                                          dt->pixfmt.aspect_mask, slot);
        if (dview == VK_NULL_HANDLE) {
          bad = true;
          gpu_fatal = did_intermediate_flush;
          bad_reason = "failed creating depth attachment view";
          break;
        }
        shared_ds_view = dview;
        depth_att.imageView = dview;
        depth_att.imageLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
        depth_att.loadOp = lop;
        depth_att.storeOp = sop;
        depth_att.clearValue.depthStencil.depth = (float)rp.depth.clear_depth;
        depth_att.clearValue.depthStencil.stencil = rp.stencil.clear_stencil;
        legacy_depth_fmt = dt->pixfmt.vk_format;
        legacy_depth_load = lop;
        legacy_depth_store = sop;
        if (wants_res && rp.depth.resolve_tex_handle != 0 && dt->sample_count > 1u) {
          vk_texture_t *rt = find_texture(w, rp.depth.resolve_tex_handle, req->client_id);
          uint32_t rmip = rt->base_level + rp.depth.resolve_level;
          uint32_t rlayer = (rt->mtl_texture_type == 7u) ? rp.depth.resolve_depth_plane
                                                         : (rt->base_slice + rp.depth.resolve_slice);
          VkImageAspectFlags rcov = VK_IMAGE_ASPECT_DEPTH_BIT;
          if (has_stencil && rp.stencil.resolve_tex_handle == rp.depth.resolve_tex_handle &&
              rp.stencil.resolve_level == rp.depth.resolve_level &&
              rp.stencil.resolve_slice == rp.depth.resolve_slice &&
              rp.stencil.resolve_depth_plane == rp.depth.resolve_depth_plane) {
            VkAttachmentStoreOp ssop = VK_ATTACHMENT_STORE_OP_DONT_CARE;
            bool swants_res = false;
            (void)kido_vk_map_store_op(rp.stencil.store_action, &ssop, &swants_res);
            if (swants_res) rcov |= VK_IMAGE_ASPECT_STENCIL_BIT;
          }
          if (backing_region_covers_full_mip(
                  rt->backing, rmip, 0u, 0u,
                  (rt->mtl_texture_type == 7u) ? rp.depth.resolve_depth_plane : 0u,
                  rt_w, rt_h, (rt->mtl_texture_type == 7u) ? layer_count : 1u,
                  rlayer, layer_count, rcov)) {
            rt->backing->needs_clear_mip_mask &= ~(1u << rmip);
          } else if (!cmd_ensure_backing_cleared(w, cmd_buf, rt->backing, rmip, 1u, slot)) {
            bad = true;
            gpu_fatal = did_intermediate_flush || w->aux_gpu_fault;
            bad_reason = "deferred clear failed for depth resolve attachment";
            break;
          }
          vk_barrier_image_access(w, cmd_buf, &rp_batch, rt->backing, rmip, 1u,
                                  VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
                                  VK_PIPELINE_STAGE_2_COLOR_ATTACHMENT_OUTPUT_BIT |
                                      VK_PIPELINE_STAGE_2_EARLY_FRAGMENT_TESTS_BIT |
                                      VK_PIPELINE_STAGE_2_LATE_FRAGMENT_TESTS_BIT,
                                  VK_ACCESS_2_COLOR_ATTACHMENT_WRITE_BIT |
                                      VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT,
                                  true, cur_enc_id, false);
          VkImageView rview = get_or_create_attachment_view(
              w, rt, rp.depth.resolve_level, rp.depth.resolve_slice, rp.depth.resolve_depth_plane,
              layer_count, rt->pixfmt.aspect_mask, slot);
          if (rview == VK_NULL_HANDLE) {
            bad = true;
            gpu_fatal = did_intermediate_flush;
            bad_reason = "failed creating depth resolve view";
            break;
          }
          shared_ds_res_view = rview;
          chosen_depth_resolve =
              kido_vk_map_depth_resolve_mode(rp.depth.resolve_filter, w->supported_depth_resolve_modes);
          depth_att.resolveMode = chosen_depth_resolve;
          depth_att.resolveImageView = rview;
          depth_att.resolveImageLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
        }
      }

      if (has_stencil) {
        vk_texture_t *st = find_texture(w, rp.stencil.tex_handle, req->client_id);
        pass_sample_count = st->sample_count;
        bool same_as_depth = has_depth && rp.stencil.tex_handle == rp.depth.tex_handle &&
                             rp.stencil.level == rp.depth.level && rp.stencil.slice == rp.depth.slice &&
                             rp.stencil.depth_plane == rp.depth.depth_plane;
        VkImageView sview = shared_ds_view;
        VkAttachmentLoadOp lop = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
        VkAttachmentStoreOp sop = VK_ATTACHMENT_STORE_OP_DONT_CARE;
        bool wants_res = false;
        (void)kido_vk_map_load_op(rp.stencil.load_action, &lop);
        (void)kido_vk_map_store_op(rp.stencil.store_action, &sop, &wants_res);
        if (!same_as_depth) {
          uint32_t amip = st->base_level + rp.stencil.level;
          uint32_t alayer = (st->mtl_texture_type == 7u) ? rp.stencil.depth_plane : (st->base_slice + rp.stencil.slice);
          VkImageAspectFlags scov = (lop == VK_ATTACHMENT_LOAD_OP_CLEAR || lop == VK_ATTACHMENT_LOAD_OP_DONT_CARE)
                                        ? VK_IMAGE_ASPECT_STENCIL_BIT
                                        : 0u;
          if (backing_region_covers_full_mip(
                  st->backing, amip, 0u, 0u, (st->mtl_texture_type == 7u) ? rp.stencil.depth_plane : 0u,
                  rt_w, rt_h, (st->mtl_texture_type == 7u) ? layer_count : 1u,
                  alayer, layer_count, scov)) {
            st->backing->needs_clear_mip_mask &= ~(1u << amip);
          } else if (!cmd_ensure_backing_cleared(w, cmd_buf, st->backing, amip, 1u, slot)) {
            bad = true;
            gpu_fatal = did_intermediate_flush || w->aux_gpu_fault;
            bad_reason = "deferred clear failed for stencil attachment";
            break;
          }
          vk_barrier_image_access(w, cmd_buf, &rp_batch, st->backing, amip, 1u,
                                  VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
                                  VK_PIPELINE_STAGE_2_EARLY_FRAGMENT_TESTS_BIT |
                                      VK_PIPELINE_STAGE_2_LATE_FRAGMENT_TESTS_BIT,
                                  VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_READ_BIT |
                                      VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT,
                                  true, cur_enc_id, false);
          sview = get_or_create_attachment_view(w, st, rp.stencil.level, rp.stencil.slice,
                                                rp.stencil.depth_plane, layer_count,
                                                st->pixfmt.aspect_mask, slot);
          if (sview == VK_NULL_HANDLE) {
            bad = true;
            gpu_fatal = did_intermediate_flush;
            bad_reason = "failed creating stencil attachment view";
            break;
          }
          shared_ds_view = sview;
        }
        stencil_att.imageView = sview;
        stencil_att.imageLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
        stencil_att.loadOp = lop;
        stencil_att.storeOp = sop;
        stencil_att.clearValue.depthStencil.depth = (float)rp.depth.clear_depth;
        stencil_att.clearValue.depthStencil.stencil = rp.stencil.clear_stencil;
        legacy_stencil_fmt = st->pixfmt.vk_format;
        legacy_stencil_load = lop;
        legacy_stencil_store = sop;
        if (wants_res && rp.stencil.resolve_tex_handle != 0 && st->sample_count > 1u) {
          bool same_res = (shared_ds_res_view != VK_NULL_HANDLE) &&
                          rp.stencil.resolve_tex_handle == rp.depth.resolve_tex_handle &&
                          rp.stencil.resolve_level == rp.depth.resolve_level &&
                          rp.stencil.resolve_slice == rp.depth.resolve_slice &&
                          rp.stencil.resolve_depth_plane == rp.depth.resolve_depth_plane;
          VkImageView rview = shared_ds_res_view;
          if (!same_res) {
            vk_texture_t *rt = find_texture(w, rp.stencil.resolve_tex_handle, req->client_id);
            uint32_t rmip = rt->base_level + rp.stencil.resolve_level;
            uint32_t rlayer = (rt->mtl_texture_type == 7u) ? rp.stencil.resolve_depth_plane
                                                           : (rt->base_slice + rp.stencil.resolve_slice);
            if (backing_region_covers_full_mip(
                    rt->backing, rmip, 0u, 0u,
                    (rt->mtl_texture_type == 7u) ? rp.stencil.resolve_depth_plane : 0u,
                    rt_w, rt_h, (rt->mtl_texture_type == 7u) ? layer_count : 1u,
                    rlayer, layer_count, VK_IMAGE_ASPECT_STENCIL_BIT)) {
              rt->backing->needs_clear_mip_mask &= ~(1u << rmip);
            } else if (!cmd_ensure_backing_cleared(w, cmd_buf, rt->backing, rmip, 1u, slot)) {
              bad = true;
              gpu_fatal = did_intermediate_flush || w->aux_gpu_fault;
              bad_reason = "deferred clear failed for stencil resolve attachment";
              break;
            }
            vk_barrier_image_access(w, cmd_buf, &rp_batch, rt->backing, rmip, 1u,
                                    VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
                                    VK_PIPELINE_STAGE_2_COLOR_ATTACHMENT_OUTPUT_BIT |
                                        VK_PIPELINE_STAGE_2_EARLY_FRAGMENT_TESTS_BIT |
                                        VK_PIPELINE_STAGE_2_LATE_FRAGMENT_TESTS_BIT,
                                    VK_ACCESS_2_COLOR_ATTACHMENT_WRITE_BIT |
                                        VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT,
                                    true, cur_enc_id, false);
            rview = get_or_create_attachment_view(w, rt, rp.stencil.resolve_level, rp.stencil.resolve_slice,
                                                  rp.stencil.resolve_depth_plane, layer_count,
                                                  rt->pixfmt.aspect_mask, slot);
            if (rview == VK_NULL_HANDLE) {
              bad = true;
              gpu_fatal = did_intermediate_flush;
              bad_reason = "failed creating stencil resolve view";
              break;
            }
          }
          stencil_att.resolveMode = kido_vk_map_stencil_resolve_mode(
              rp.stencil.resolve_filter, chosen_depth_resolve,
              w->supported_stencil_resolve_modes, w->independent_ds_resolve);
          stencil_att.resolveImageView = rview;
          stencil_att.resolveImageLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
        }
      }

      vk_barrier_batch_flush(w, cmd_buf, &rp_batch);

      if (rp_use_legacy_rp) {
        if (has_depth || has_stencil) {
          legacy_clears[legacy_fb_count].depthStencil.depth = (float)rp.depth.clear_depth;
          legacy_clears[legacy_fb_count].depthStencil.stencil = rp.stencil.clear_stencil;
          legacy_fb_views[legacy_fb_count++] = shared_ds_view;
        }
        if (!begin_fbfetch_legacy_render_pass(
                w, slot, cmd_buf, eff_color_count, legacy_color_fmts, legacy_color_loads,
                legacy_color_stores, legacy_depth_fmt, legacy_depth_load, legacy_depth_store,
                legacy_stencil_fmt, legacy_stencil_load, legacy_stencil_store, pass_sample_count,
                legacy_fb_count, legacy_fb_views, legacy_clears, rt_w, rt_h, layer_count,
                &bad_reason)) {
          bad = true;
          gpu_fatal = did_intermediate_flush;
          break;
        }
      } else {
        VkRenderingInfo ri = {
            .sType = VK_STRUCTURE_TYPE_RENDERING_INFO,
            .renderArea = {{0, 0}, {rt_w, rt_h}},
            .layerCount = layer_count,
            .colorAttachmentCount = eff_color_count,
            .pColorAttachments = eff_color_count ? color_atts : NULL,
            .pDepthAttachment = has_depth ? &depth_att : NULL,
            .pStencilAttachment = has_stencil ? &stencil_att : NULL,
        };
        w->pfn_cmd_begin_rendering(cmd_buf, &ri);
      }
      render_enc_reset(&rs, rt_w, rt_h, eff_color_count, has_depth, has_stencil);
      rs.layer_count = layer_count;
      rs.using_legacy_rp = rp_use_legacy_rp;
      for (uint32_t i = 0u; i < eff_color_count; i++) {
        rs.color_att_views[i] = pass_color_views[i];
        rs.color_att_layouts[i] = pass_color_layouts[i];
      }
      any_gpu_cmd = true;
      break;
    }

    case KMTL_CMD_SET_RENDER_PIPELINE: {
      struct kmtl_cmd_set_state c;
      memcpy(&c, rec, sizeof(c));
      ptrdiff_t nidx = find_render_pipeline_idx(w, c.state_handle, req->client_id);
      if (nidx != rs.cur_rpso_idx) {
        rs.cur_rpso_idx = nidx;
        rs.dirty_mask |= KMTL_DIRTY_PIPELINE | KMTL_DIRTY_VTX_BUFS | KMTL_DIRTY_VTX_DESC |
                         KMTL_DIRTY_FRAG_DESC | KMTL_DIRTY_PUSH_CONST;
      }
      break;
    }

    case KMTL_CMD_SET_VIEWPORT: {
      struct kmtl_cmd_set_viewport c;
      memcpy(&c, rec, sizeof(c));
      rs.num_viewports = 1u;
      rs.viewports[0] = c.vp;
      rs.dirty_mask |= KMTL_DIRTY_VIEWPORT;
      break;
    }

    case KMTL_CMD_SET_VIEWPORTS: {
      struct kmtl_cmd_set_viewports c;
      memcpy(&c, rec, sizeof(c));
      rs.num_viewports = c.count;
      memcpy(rs.viewports, rec + sizeof(c), (size_t)c.count * sizeof(struct kmtl_viewport_data));
      rs.dirty_mask |= KMTL_DIRTY_VIEWPORT;
      break;
    }

    case KMTL_CMD_SET_SCISSOR_RECT: {
      struct kmtl_cmd_set_scissor c;
      memcpy(&c, rec, sizeof(c));
      rs.num_scissors = 1u;
      rs.scissors[0] = c.rect;
      rs.dirty_mask |= KMTL_DIRTY_SCISSOR;
      break;
    }

    case KMTL_CMD_SET_SCISSOR_RECTS: {
      struct kmtl_cmd_set_scissors c;
      memcpy(&c, rec, sizeof(c));
      rs.num_scissors = c.count;
      memcpy(rs.scissors, rec + sizeof(c), (size_t)c.count * sizeof(struct kmtl_scissor_data));
      rs.dirty_mask |= KMTL_DIRTY_SCISSOR;
      break;
    }

    case KMTL_CMD_SET_CULL_MODE: {
      struct kmtl_cmd_set_u32 c;
      memcpy(&c, rec, sizeof(c));
      if (rs.cull_mode != c.value) {
        rs.cull_mode = c.value;
        rs.dirty_mask |= KMTL_DIRTY_CULL;
      }
      break;
    }

    case KMTL_CMD_SET_FRONT_FACING_WINDING: {
      struct kmtl_cmd_set_u32 c;
      memcpy(&c, rec, sizeof(c));
      if (rs.front_winding != c.value) {
        rs.front_winding = c.value;
        rs.dirty_mask |= KMTL_DIRTY_FRONT_FACE;
      }
      break;
    }

    case KMTL_CMD_SET_TRIANGLE_FILL_MODE: {
      struct kmtl_cmd_set_u32 c;
      memcpy(&c, rec, sizeof(c));
      if (rs.fill_mode != c.value) {
        rs.fill_mode = c.value;
        rs.dirty_mask |= KMTL_DIRTY_PIPELINE;
      }
      break;
    }

    case KMTL_CMD_SET_DEPTH_STENCIL_STATE: {
      struct kmtl_cmd_set_state c;
      memcpy(&c, rec, sizeof(c));
      if (c.state_handle == 0) {
        render_enc_set_default_ds(&rs.ds);
      } else {
        vk_depth_stencil_t *d = find_depth_stencil(w, c.state_handle, req->client_id);
        if (d) rs.ds = *d;
      }
      rs.dirty_mask |= KMTL_DIRTY_DEPTH_STENCIL;
      break;
    }

    case KMTL_CMD_SET_DEPTH_BIAS: {
      struct kmtl_cmd_set_depth_bias c;
      memcpy(&c, rec, sizeof(c));
      rs.depth_bias = c.depth_bias;
      rs.depth_bias_slope = c.slope_scale;
      rs.depth_bias_clamp = c.clamp;
      rs.dirty_mask |= KMTL_DIRTY_DEPTH_BIAS;
      break;
    }

    case KMTL_CMD_SET_DEPTH_CLIP_MODE: {
      struct kmtl_cmd_set_u32 c;
      memcpy(&c, rec, sizeof(c));
      if (rs.depth_clip_mode != c.value) {
        rs.depth_clip_mode = c.value;
        rs.dirty_mask |= KMTL_DIRTY_PIPELINE;
      }
      break;
    }

    case KMTL_CMD_SET_STENCIL_REF: {
      struct kmtl_cmd_set_u32 c;
      memcpy(&c, rec, sizeof(c));
      uint32_t nf = c.value;
      uint32_t nb = (hdr.flags & 1u) ? c.aux : c.value;
      if (rs.stencil_ref_front != nf || rs.stencil_ref_back != nb) {
        rs.stencil_ref_front = nf;
        rs.stencil_ref_back = nb;
        rs.dirty_mask |= KMTL_DIRTY_STENCIL_REF;
      }
      break;
    }

    case KMTL_CMD_SET_BLEND_COLOR: {
      struct kmtl_cmd_set_blend_color c;
      memcpy(&c, rec, sizeof(c));
      rs.blend_color[0] = c.r;
      rs.blend_color[1] = c.g;
      rs.blend_color[2] = c.b;
      rs.blend_color[3] = c.a;
      rs.dirty_mask |= KMTL_DIRTY_BLEND_COLOR;
      break;
    }

    case KMTL_CMD_SET_VISIBILITY_RESULT_MODE: {
      struct kmtl_cmd_set_visibility_mode c;
      memcpy(&c, rec, sizeof(c));
      if (rs.occ_active && slot->occ_query_pool) {
        vkCmdEndQuery(cmd_buf, slot->occ_query_pool, rs.occ_cur_query);
        rs.occ_active = false;
      }
      if (c.mode != KMTL_VISIBILITY_MODE_DISABLED && slot->occ_query_pool &&
          rs.occ_next_query < KMTL_OCC_QUERY_CAP && rs.occ_rec_count < KMTL_OCC_QUERY_CAP) {
        ptrdiff_t bidx = find_buffer_idx(w, c.buf_handle, req->client_id);
        if (bidx >= 0) {
          uint32_t qidx = rs.occ_next_query++;
          VkQueryControlFlags qflags =
              (c.mode == KMTL_VISIBILITY_MODE_COUNTING && w->has_occlusion_query_precise)
                  ? VK_QUERY_CONTROL_PRECISE_BIT
                  : 0u;
          vkCmdBeginQuery(cmd_buf, slot->occ_query_pool, qidx, qflags);
          rs.occ_active = true;
          rs.occ_cur_query = qidx;
          rs.occ_rec_qidx[rs.occ_rec_count] = qidx;
          rs.occ_rec_buf[rs.occ_rec_count] = bidx;
          rs.occ_rec_off[rs.occ_rec_count] = c.offset;
          rs.occ_rec_count++;
          any_gpu_cmd = true;
        }
      }
      break;
    }

    case KMTL_CMD_SET_VERTEX_BUFFER:
    case KMTL_CMD_SET_FRAGMENT_BUFFER: {
      uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_BUFFER) ? 1u : 0u;
      struct kmtl_cmd_set_buffer c;
      memcpy(&c, rec, sizeof(c));
      rs.is_bytes[st][c.index] = false;
      rs.bytes_src[st][c.index] = NULL;
      rs.bytes_len[st][c.index] = 0;
      if (c.buf_handle == 0) {
        rs.buf_idx[st][c.index] = -1;
        rs.buf_off[st][c.index] = 0;
      } else {
        rs.buf_idx[st][c.index] = find_buffer_idx(w, c.buf_handle, req->client_id);
        rs.buf_off[st][c.index] = c.offset;
      }
      rs.dirty_mask |= (st == 0u) ? (KMTL_DIRTY_VTX_BUFS | KMTL_DIRTY_VTX_DESC | KMTL_DIRTY_PUSH_CONST)
                                  : KMTL_DIRTY_FRAG_DESC;
      break;
    }

    case KMTL_CMD_SET_VERTEX_BUFFER_OFFSET:
    case KMTL_CMD_SET_FRAGMENT_BUFFER_OFFSET: {
      uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_BUFFER_OFFSET) ? 1u : 0u;
      struct kmtl_cmd_set_buffer_offset c;
      memcpy(&c, rec, sizeof(c));
      if (rs.buf_off[st][c.index] != c.offset) {
        rs.buf_off[st][c.index] = c.offset;
        rs.dirty_mask |= (st == 0u) ? (KMTL_DIRTY_VTX_BUFS | KMTL_DIRTY_VTX_DESC | KMTL_DIRTY_PUSH_CONST)
                                    : KMTL_DIRTY_FRAG_DESC;
      }
      break;
    }

    case KMTL_CMD_SET_VERTEX_BYTES:
    case KMTL_CMD_SET_FRAGMENT_BYTES: {
      uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_BYTES) ? 1u : 0u;
      struct kmtl_cmd_set_bytes c;
      memcpy(&c, rec, sizeof(c));
      if (!slot_ensure_staging(w, slot)) {
        bad = true;
        bad_status = KMTL_ERR_NOMEM;
        gpu_fatal = did_intermediate_flush;
        bad_reason = "failed to allocate slot staging buffer";
        break;
      }
      uint64_t off = align_up(staging_cursor, g_bytes_align);
      if (off + c.length > w->slot_staging_bytes) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = "staging buffer exhausted inside render pass";
        break;
      }
      memcpy(slot->staging_ptr + off, rec + sizeof(c), c.length);
      staging_cursor = off + c.length;
      slot_note_staging_write(slot, staging_cursor);
      rs.buf_idx[st][c.index] = -1;
      rs.is_bytes[st][c.index] = true;
      rs.bytes_src[st][c.index] = rec + sizeof(c);
      rs.bytes_off[st][c.index] = off;
      rs.bytes_len[st][c.index] = c.length;
      rs.dirty_mask |= (st == 0u) ? (KMTL_DIRTY_VTX_BUFS | KMTL_DIRTY_VTX_DESC | KMTL_DIRTY_PUSH_CONST)
                                  : KMTL_DIRTY_FRAG_DESC;
      break;
    }

    case KMTL_CMD_SET_VERTEX_TEXTURE:
    case KMTL_CMD_SET_FRAGMENT_TEXTURE: {
      uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_TEXTURE) ? 1u : 0u;
      struct kmtl_cmd_set_texture c;
      memcpy(&c, rec, sizeof(c));
      if (c.index < KMTL_VK_MAX_GFX_TEXTURES) {
        ptrdiff_t nidx = c.tex_handle ? find_texture_idx(w, c.tex_handle, req->client_id) : -1;
        if (rs.tex_idx[st][c.index] != nidx) {
          rs.tex_idx[st][c.index] = nidx;
          rs.dirty_mask |= (st == 0u) ? KMTL_DIRTY_VTX_DESC : KMTL_DIRTY_FRAG_DESC;
        }
      }
      break;
    }

    case KMTL_CMD_SET_VERTEX_SAMPLER:
    case KMTL_CMD_SET_FRAGMENT_SAMPLER: {
      uint32_t st = (hdr.op == KMTL_CMD_SET_FRAGMENT_SAMPLER) ? 1u : 0u;
      struct kmtl_cmd_set_sampler c;
      memcpy(&c, rec, sizeof(c));
      if (c.index < KMTL_VK_MAX_GFX_SAMPLERS) {
        ptrdiff_t nidx = c.sampler_handle ? find_sampler_idx(w, c.sampler_handle, req->client_id) : -1;
        if (rs.samp_idx[st][c.index] != nidx) {
          rs.samp_idx[st][c.index] = nidx;
          rs.dirty_mask |= (st == 0u) ? KMTL_DIRTY_VTX_DESC : KMTL_DIRTY_FRAG_DESC;
        }
      }
      break;
    }

    case KMTL_CMD_DRAW_PRIMITIVES: {
      struct kmtl_cmd_draw_primitives c;
      memcpy(&c, rec, sizeof(c));
      const char *derr = NULL;
      if (!prepare_draw_call(w, slot, &rs, &staging_cursor, c.primitive_type, &derr)) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = derr ? derr : "drawPrimitives failed";
        break;
      }
      if (c.vertex_count > 0) {
        vkCmdDraw(cmd_buf, (uint32_t)c.vertex_count, (uint32_t)c.instance_count,
                  (uint32_t)c.vertex_start, (uint32_t)c.base_instance);
      }
      any_gpu_cmd = true;
      break;
    }

    case KMTL_CMD_DRAW_INDEXED_PRIMITIVES: {
      struct kmtl_cmd_draw_indexed c;
      memcpy(&c, rec, sizeof(c));
      const char *derr = NULL;
      if (!prepare_draw_call(w, slot, &rs, &staging_cursor, c.primitive_type, &derr)) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = derr ? derr : "drawIndexedPrimitives failed";
        break;
      }
      ptrdiff_t ibidx = find_buffer_idx(w, c.index_buf_handle, req->client_id);
      VkBuffer ibuf = w->buffers[ibidx].buffer;
      VkIndexType itype = (c.index_type == 0u) ? VK_INDEX_TYPE_UINT16 : VK_INDEX_TYPE_UINT32;
      if (rs.bound_idx_buf != ibuf || rs.bound_idx_off != c.index_buf_offset ||
          rs.bound_idx_type != itype) {
        vkCmdBindIndexBuffer(cmd_buf, ibuf, c.index_buf_offset, itype);
        rs.bound_idx_buf = ibuf;
        rs.bound_idx_off = c.index_buf_offset;
        rs.bound_idx_type = itype;
      }
      if (c.index_count > 0) {
        vkCmdDrawIndexed(cmd_buf, (uint32_t)c.index_count, (uint32_t)c.instance_count, 0u,
                         (int32_t)c.base_vertex, (uint32_t)c.base_instance);
      }
      any_gpu_cmd = true;
      break;
    }

    case KMTL_CMD_DRAW_PRIMITIVES_INDIRECT: {
      struct kmtl_cmd_draw_indirect c;
      memcpy(&c, rec, sizeof(c));
      const char *derr = NULL;
      if (!prepare_draw_call(w, slot, &rs, &staging_cursor, c.primitive_type, &derr)) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = derr ? derr : "drawPrimitives indirect failed";
        break;
      }
      ptrdiff_t ibidx = find_buffer_idx(w, c.buf_handle, req->client_id);
      vkCmdDrawIndirect(cmd_buf, w->buffers[ibidx].buffer, c.buf_offset, 1u, 16u);
      chunk_dispatches++;
      if (KMTL_INDIRECT_WG_ESTIMATE <= UINT64_MAX - chunk_workgroups) chunk_workgroups += KMTL_INDIRECT_WG_ESTIMATE;
      else chunk_workgroups = UINT64_MAX;
      any_gpu_cmd = true;
      break;
    }

    case KMTL_CMD_DRAW_INDEXED_PRIMITIVES_INDIRECT: {
      struct kmtl_cmd_draw_indexed_indirect c;
      memcpy(&c, rec, sizeof(c));
      const char *derr = NULL;
      if (!prepare_draw_call(w, slot, &rs, &staging_cursor, c.primitive_type, &derr)) {
        bad = true;
        gpu_fatal = did_intermediate_flush;
        bad_reason = derr ? derr : "drawIndexedPrimitives indirect failed";
        break;
      }
      ptrdiff_t idx_b = find_buffer_idx(w, c.index_buf_handle, req->client_id);
      ptrdiff_t ind_b = find_buffer_idx(w, c.indirect_buf_handle, req->client_id);
      VkBuffer ibuf = w->buffers[idx_b].buffer;
      VkIndexType itype = (c.index_type == 0u) ? VK_INDEX_TYPE_UINT16 : VK_INDEX_TYPE_UINT32;
      if (rs.bound_idx_buf != ibuf || rs.bound_idx_off != c.index_buf_offset ||
          rs.bound_idx_type != itype) {
        vkCmdBindIndexBuffer(cmd_buf, ibuf, c.index_buf_offset, itype);
        rs.bound_idx_buf = ibuf;
        rs.bound_idx_off = c.index_buf_offset;
        rs.bound_idx_type = itype;
      }
      vkCmdDrawIndexedIndirect(cmd_buf, w->buffers[ind_b].buffer, c.indirect_buf_offset, 1u, 20u);
      chunk_dispatches++;
      if (KMTL_INDIRECT_WG_ESTIMATE <= UINT64_MAX - chunk_workgroups) chunk_workgroups += KMTL_INDIRECT_WG_ESTIMATE;
      else chunk_workgroups = UINT64_MAX;
      any_gpu_cmd = true;
      break;
    }

    case KMTL_CMD_PRESENT_DRAWABLE: {
      struct kmtl_cmd_present_drawable pc;
      memcpy(&pc, rec, sizeof(pc));
      kmtl_surface_t *surf = kmtl_surface_find(&w->surfaces, pc.surface_handle, req->client_id);
      if (!surf) {
        bad = true;
        bad_status = KMTL_ERR_INVAL;
        bad_reason = "presentDrawable surface disappeared";
        break;
      }
      if ((pc.flags & KMTL_PRESENT_FLAG_DISCARD) != 0u) {
        (void)kmtl_surface_discard(surf, pc.drawable_id);
        break;
      }
      if (rs.active) {
        w->pfn_cmd_end_rendering(cmd_buf);
        rs.active = false;
      }
      uint32_t sidx = 0u;
      uint32_t sgen = 0u;
      uint64_t tex_h = 0u;
      if (!kmtl_surface_begin_present(surf, pc.drawable_id, &sidx, &tex_h, &sgen)) {
        bad = true;
        bad_status = KMTL_ERR_INVAL;
        bad_reason = "failed transitioning drawable to presenting";
        break;
      }
      vk_texture_t *tx = find_texture(w, tex_h, req->client_id);
      slot->has_present = true;
      slot->present_surface_handle = pc.surface_handle;
      slot->present_tex_handle = tex_h;
      slot->present_slot_idx = sidx;
      slot->present_slot_gen = sgen;
      slot->present_data_len = 0u;
      if (tx && tx->backing && !tx->pixfmt.is_compressed && !tx->pixfmt.is_ycbcr_2p &&
          tx->width > 0u && tx->height > 0u && tx->pixfmt.block_bytes > 0u) {
        uint64_t stage_bpp = tx->pixfmt.is_xr10 ? 8ULL : (uint64_t)tx->pixfmt.block_bytes;
        uint32_t wire_pf = tx->pixfmt.is_xr10 ? MTL_FMT_RGBA16_FLOAT : tx->mtl_pixel_format;
        uint64_t row_bytes = (uint64_t)tx->width * stage_bpp;
        uint64_t total_bytes = row_bytes * (uint64_t)tx->height;
        uint64_t cap_limit = w->display.map_base ? (uint64_t)w->display.max_slot_bytes : 0ULL;
        if (total_bytes > 0ULL && total_bytes <= cap_limit && total_bytes <= (uint64_t)UINT32_MAX) {
          uint64_t need_alloc = align_up(total_bytes, 4096u);
          if (need_alloc > 0ULL && slot->present_cap < need_alloc) {
            if (slot->present_ptr && slot->present_mem) {
              vkUnmapMemory(w->device, slot->present_mem);
              slot->present_ptr = NULL;
            }
            if (slot->present_buf) vkDestroyBuffer(w->device, slot->present_buf, NULL);
            if (slot->present_mem) vkFreeMemory(w->device, slot->present_mem, NULL);
            slot->present_buf = VK_NULL_HANDLE;
            slot->present_mem = VK_NULL_HANDLE;
            slot->present_cap = 0ULL;
            void *mapped = NULL;
            if (alloc_host_visible_vk_buffer(w, need_alloc, &slot->present_buf, &slot->present_mem, &mapped)) {
              slot->present_ptr = (uint8_t *)mapped;
              slot->present_cap = need_alloc;
            }
          }
          if (slot->present_buf && slot->present_ptr && slot->present_cap >= total_bytes) {
            if (!cmd_ensure_backing_cleared(w, cmd_buf, tx->backing, 0u, 1u, slot)) {
              bad = true;
              gpu_fatal = did_intermediate_flush || w->aux_gpu_fault;
              bad_reason = "deferred clear failed before presentDrawable";
              break;
            }
            vk_barrier_batch_t pbb;
            vk_barrier_batch_init(&pbb);
            vk_barrier_image_access(w, cmd_buf, &pbb, tx->backing, 0u, 1u,
                                    VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                                    VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                                    VK_ACCESS_2_TRANSFER_READ_BIT,
                                    false, cur_enc_id, false);
            vk_barrier_batch_flush(w, cmd_buf, &pbb);
            VkBufferImageCopy reg = {
                .bufferOffset = 0,
                .bufferRowLength = 0,
                .bufferImageHeight = 0,
                .imageSubresource = {
                    .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
                    .mipLevel = 0u,
                    .baseArrayLayer = 0u,
                    .layerCount = 1u,
                },
                .imageOffset = {0, 0, 0},
                .imageExtent = {tx->width, tx->height, 1u},
            };
            vkCmdCopyImageToBuffer(cmd_buf, tx->backing->image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                                   slot->present_buf, 1u, &reg);
            slot->present_width = tx->width;
            slot->present_height = tx->height;
            slot->present_mtl_pf = wire_pf;
            slot->present_bpr = (uint32_t)row_bytes;
            slot->present_data_len = (uint32_t)total_bytes;
            any_gpu_cmd = true;
          }
        }
      }
      break;
    }

    default:
      break;
    }
  }

  if (!bad && rs.active) {
    w->pfn_cmd_end_rendering(cmd_buf);
    rs.active = false;
  }
  if (use_ts && any_gpu_cmd && !bad) {
    vkCmdWriteTimestamp(cmd_buf, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, slot->query_pool, 1);
  }
  if (!bad && vkEndCommandBuffer(cmd_buf) != VK_SUCCESS) {
    bad = true;
    gpu_fatal = did_intermediate_flush;
    bad_reason = "vkEndCommandBuffer failed";
  }
  if (bad) {
    if (submitted_pending) {
      /* Never reset a pending VkCommandBuffer or destroy objects while GPU execution may be active. */
      if (early_replied) {
        fail_early_replied_queue(w, q, seq, KMTL_ERR_GPU, false);
      } else {
        send_err(w->sock_fd, KMTL_ERR_GPU, bad_reason, out_cap);
      }
      return false;
    }
    slot_restore_tex_layouts(w, slot);
    if (slot->has_present) {
      if (w->surfaces_init) {
        kmtl_surface_t *psurf = kmtl_surface_find(&w->surfaces, slot->present_surface_handle, req->client_id);
        if (psurf) {
          (void)kmtl_surface_finish_present(psurf, slot->present_slot_idx, slot->present_slot_gen);
        }
      }
      slot->has_present = false;
      slot->present_data_len = 0u;
    }
    vkResetCommandBuffer(cmd_buf, 0);
    if ((slot->n_deferred_pipes > 0 || slot->n_deferred_views > 0) && w->slots_in_flight > 0) {
      if (!drain_all_inflight(w)) {
        if (early_replied) {
          fail_early_replied_queue(w, q, seq, KMTL_ERR_GPU, false);
        } else {
          send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        }
        return false;
      }
    }
    slot_destroy_deferred(w, slot);
    slot_reset_desc_pools(w, slot);
    cmd_slot_release_idle(w, slot);
    if (early_replied) {
      int32_t err_code = gpu_fatal ? KMTL_ERR_GPU : bad_status;
      fail_early_replied_queue(w, q, seq, err_code, true);
      return !gpu_fatal && q->last_error != KMTL_ERR_GPU;
    }
    if (gpu_fatal) {
      send_err(w->sock_fd, KMTL_ERR_GPU, bad_reason, out_cap);
      return false;
    }
    return send_err(w->sock_fd, bad_status, bad_reason, out_cap);
  }

  uint64_t submit_ns = did_intermediate_flush ? first_submit_ns : monotonic_ns();
  if (any_gpu_cmd) {
    vkResetFences(w->device, 1, &slot->fence);
    VkSubmitInfo si = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
        .commandBufferCount = 1,
        .pCommandBuffers = &cmd_buf,
    };
    VkResult vr = vkQueueSubmit(w->queue, 1, &si, slot->fence);
    if (vr != VK_SUCCESS) {
      slot_restore_tex_layouts(w, slot);
      bool safe_destroy = ((slot->n_deferred_pipes == 0 && slot->n_deferred_views == 0) ||
                           w->slots_in_flight == 0 || drain_all_inflight(w));
      if (safe_destroy) {
        slot_destroy_deferred(w, slot);
        slot_reset_desc_pools(w, slot);
        cmd_slot_release_idle(w, slot);
      }
      if (early_replied) {
        fail_early_replied_queue(w, q, seq, KMTL_ERR_GPU, false);
      } else {
        send_err(w->sock_fd, KMTL_ERR_GPU, "vkQueueSubmit failed", out_cap);
      }
      return false;
    }
  }

  if (slot->has_present && w->kms.enabled) {
    vk_texture_t *ptx = find_texture(w, slot->present_tex_handle, req->client_id);
    if (ptx && ptx->backing && !ptx->pixfmt.is_compressed && !ptx->pixfmt.is_ycbcr_2p &&
        ptx->width > 0u && ptx->height > 0u) {
      if (ptx->backing->needs_clear_mip_mask & 1u) {
        (void)ensure_backing_cleared_aux(w, ptx->backing, 0u, 1u);
      }
      (void)kido_vk_kms_present(&w->kms,
                                ptx->backing->image,
                                ptx->backing->vk_format,
                                ptx->width,
                                ptx->height,
                                &ptx->backing->mip_layouts[0],
                                w->has_sync2,
                                w->pfn_cmd_pipeline_barrier2,
                                worker_fence_timeout_ns(w));
      ptx->backing->mip_sync[0].epoch = w->sync_epoch;
      ptx->backing->mip_sync[0].pending_read_stages |= VK_PIPELINE_STAGE_2_TRANSFER_BIT;
    }
  }

  if (!early_replied) {
    seq = ++q->submitted_seq;
  }
  w->last_submit_ns = submit_ns;
  if (!any_gpu_cmd && !did_intermediate_flush && w->slots_in_flight == 0) {
    if (slot->has_present) {
      if (w->surfaces_init) {
        kmtl_surface_t *psurf = kmtl_surface_find(&w->surfaces, slot->present_surface_handle, req->client_id);
        if (psurf) {
          (void)kmtl_surface_finish_present(psurf, slot->present_slot_idx, slot->present_slot_gen);
        }
      }
      slot->has_present = false;
      slot->present_data_len = 0u;
    }
    slot_destroy_deferred(w, slot);
    slot_reset_desc_pools(w, slot);
    cmd_slot_release_idle(w, slot);
    q->completed_seq = seq;
    q->last_start_ns = submit_ns;
    q->last_end_ns = submit_ns;
    q->timings[seq & 63u] = (vk_seq_timing_t){seq, submit_ns, submit_ns};
    publish_queue_completed(w, q);
  } else {
    publish_queue_scheduled(w, q, seq);
    /* Pin all referenced resources until slot retires. */
    slot->in_flight = true;
    slot->has_gpu_cmd = any_gpu_cmd;
    slot->had_timestamps = use_ts && any_gpu_cmd && !did_intermediate_flush;
    slot->queue_handle = q->handle;
    slot->client_id = req->client_id;
    slot->queue_seq = seq;
    slot->submit_ns = submit_ns;
    for (size_t i = 0; i < slot->n_touched; i++) {
      size_t bidx = slot->touched_idx[i];
      w->buffers[bidx].inflight_refs++;
      if (slot->touched_written[i]) w->buffers[bidx].inflight_write_refs++;
    }
    for (size_t i = 0; i < slot->n_used_psos; i++) {
      w->pipelines[slot->used_pso_idx[i]].inflight_refs++;
    }
    for (size_t i = 0; i < slot->n_used_texs; i++) {
      w->textures[slot->used_tex_idx[i]].inflight_refs++;
    }
    for (size_t i = 0; i < slot->n_used_samps; i++) {
      w->samplers[slot->used_samp_idx[i]].inflight_refs++;
    }
    for (size_t i = 0; i < slot->n_used_rpsos; i++) {
      w->render_pipelines[slot->used_rpso_idx[i]].inflight_refs++;
    }
    for (size_t i = 0; i < slot->n_used_as; i++) {
      w->accel_structs[slot->used_as_idx[i]].inflight_refs++;
    }
    inflight_push(w, slot);
  }

  if (req->arg0 & KMTL_COMMIT_WAIT_COMPLETED) {
    if (!retire_up_to_queue_seq(w, q, seq) || !flush_gpu_dirty_buffers(w, req->client_id)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "vkWaitForFences failed or timed out", out_cap);
      return false;
    }
    vk_seq_timing_t t = q->timings[seq & 63u];
    struct kmtl_resp_hdr resp;
    memset(&resp, 0, sizeof(resp));
    resp.status = KMTL_OK;
    resp.arg0 = (t.seq == seq) ? t.gpu_start_ns : q->last_start_ns;
    resp.arg1 = (t.seq == seq) ? t.gpu_end_ns : q->last_end_ns;
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  /* Pipelined async commit: return sequence immediately while GPU executes in parallel! */
  if (early_replied) {
    return true;
  }
  struct kmtl_resp_hdr resp;
  memset(&resp, 0, sizeof(resp));
  resp.status = KMTL_OK;
  resp.arg0 = seq;
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}
