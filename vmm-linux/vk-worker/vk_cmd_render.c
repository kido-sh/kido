/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_commit_internal.h"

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

static bool begin_fbfetch_legacy_render_pass(worker_t *w,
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

static bool swizzle_eq(VkComponentMapping a, VkComponentMapping b) {
  return a.r == b.r && a.g == b.g && a.b == b.b && a.a == b.a;
}

static bool slot_acquire_alias_scratch(worker_t *w,
                                       vk_cmd_slot_t *slot,
                                       const vk_texture_t *t,
                                       uint64_t *used_mask,
                                       vk_alias_scratch_t **out_sc,
                                       const char **out_err) {
  VkFormat img_fmt = t->backing->vk_format;
  VkFormat view_fmt = t->pixfmt.vk_format;
  VkImageType img_type = t->backing->img_type;
  VkImageViewType view_type = t->view_type;
  bool is_3d_img = (img_type == VK_IMAGE_TYPE_3D);
  if (is_3d_img && t->mtl_texture_type != 7u) {
    *out_err = "non-3D view of 3D texture unsupported for aliased attachment split";
    return false;
  }
  uint32_t width = t->width;
  uint32_t height = t->height;
  uint32_t depth = is_3d_img ? t->depth : 1u;
  uint32_t mip_levels = t->mip_levels;
  uint32_t array_layers = is_3d_img ? 1u : t->total_slices;
  VkImageCreateFlags cflags = 0u;
  if (t->mtl_texture_type == 5u || t->mtl_texture_type == 6u) {
    cflags |= VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT;
  }
  if (is_3d_img) {
    cflags |= VK_IMAGE_CREATE_2D_ARRAY_COMPATIBLE_BIT;
  }
  if (view_fmt != img_fmt) {
    cflags |= VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT;
  }
  VkImageAspectFlags aspect_mask = t->backing->aspect_mask;
  VkImageAspectFlags sample_aspect = t->pixfmt.is_depth     ? VK_IMAGE_ASPECT_DEPTH_BIT
                                     : t->pixfmt.is_stencil ? VK_IMAGE_ASPECT_STENCIL_BIT
                                                            : VK_IMAGE_ASPECT_COLOR_BIT;
  VkComponentMapping swizzle = t->swizzle;

  for (uint32_t i = 0u; i < slot->n_alias_scratch; i++) {
    if ((*used_mask & (1ULL << i)) != 0ULL) continue;
    vk_alias_scratch_t *sc = &slot->alias_scratch[i];
    if (sc->vk_format == img_fmt && sc->view_format == view_fmt &&
        sc->img_type == img_type && sc->view_type == view_type &&
        sc->create_flags == cflags && sc->aspect_mask == aspect_mask &&
        sc->sample_aspect == sample_aspect && swizzle_eq(sc->swizzle, swizzle) &&
        sc->width == width && sc->height == height && sc->depth == depth &&
        sc->mip_levels == mip_levels && sc->array_layers == array_layers) {
      *used_mask |= (1ULL << i);
      sc->last_use_gen = ++slot->alias_scratch_gen;
      *out_sc = sc;
      return true;
    }
  }

  VkImageCreateInfo ici = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
      .flags = cflags,
      .imageType = img_type,
      .format = img_fmt,
      .extent = {width, height, depth},
      .mipLevels = mip_levels,
      .arrayLayers = array_layers,
      .samples = VK_SAMPLE_COUNT_1_BIT,
      .tiling = VK_IMAGE_TILING_OPTIMAL,
      .usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_SAMPLED_BIT,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
      .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
  };
  VkImage img = VK_NULL_HANDLE;
  if (vkCreateImage(w->device, &ici, NULL, &img) != VK_SUCCESS) {
    *out_err = "failed creating aliased-attachment scratch VkImage";
    return false;
  }
  VkMemoryRequirements mr;
  vkGetImageMemoryRequirements(w->device, img, &mr);
  if (!vram_budget_allows(w, mr.size)) {
    worker_evict_idle_alias_scratches(w);
  }
  if (!vram_budget_allows(w, mr.size)) {
    vkDestroyImage(w->device, img, NULL);
    *out_err = "aliased-attachment scratch image exceeds VRAM quota";
    return false;
  }
  int mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
  if (mtype < 0) mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits, 0);
  if (mtype < 0) {
    vkDestroyImage(w->device, img, NULL);
    *out_err = "no suitable memory type for aliased-attachment scratch image";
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
    *out_err = "vkAllocateMemory failed for aliased-attachment scratch image";
    return false;
  }
  if (vkBindImageMemory(w->device, img, mem, 0) != VK_SUCCESS) {
    vkDestroyImage(w->device, img, NULL);
    vkFreeMemory(w->device, mem, NULL);
    *out_err = "vkBindImageMemory failed for aliased-attachment scratch image";
    return false;
  }
  VkImageViewCreateInfo ivci = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
      .image = img,
      .viewType = view_type,
      .format = view_fmt,
      .components = swizzle,
      .subresourceRange = {
          .aspectMask = sample_aspect,
          .baseMipLevel = 0u,
          .levelCount = mip_levels,
          .baseArrayLayer = 0u,
          .layerCount = array_layers,
      },
  };
  VkImageView view = VK_NULL_HANDLE;
  if (vkCreateImageView(w->device, &ivci, NULL, &view) != VK_SUCCESS) {
    vkDestroyImage(w->device, img, NULL);
    vkFreeMemory(w->device, mem, NULL);
    *out_err = "vkCreateImageView failed for aliased-attachment scratch image";
    return false;
  }

  uint32_t dst_idx = KMTL_SLOT_ALIAS_SCRATCH_CAP;
  if (slot->n_alias_scratch < KMTL_SLOT_ALIAS_SCRATCH_CAP) {
    dst_idx = slot->n_alias_scratch++;
  } else {
    uint64_t best_gen = UINT64_MAX;
    for (uint32_t i = 0u; i < KMTL_SLOT_ALIAS_SCRATCH_CAP; i++) {
      if ((*used_mask & (1ULL << i)) != 0ULL) continue;
      if (slot->alias_scratch[i].last_use_gen < best_gen) {
        best_gen = slot->alias_scratch[i].last_use_gen;
        dst_idx = i;
      }
    }
    if (dst_idx >= KMTL_SLOT_ALIAS_SCRATCH_CAP) {
      vkDestroyImageView(w->device, view, NULL);
      vkDestroyImage(w->device, img, NULL);
      vkFreeMemory(w->device, mem, NULL);
      *out_err = "aliased-attachment scratch cache exhausted";
      return false;
    }
    vk_alias_scratch_t old = slot->alias_scratch[dst_idx];
    if (!slot_push_deferred_view(slot, old.view)) {
      vkDestroyImageView(w->device, view, NULL);
      vkDestroyImage(w->device, img, NULL);
      vkFreeMemory(w->device, mem, NULL);
      *out_err = "host OOM retiring aliased-attachment scratch view";
      return false;
    }
    if (!slot_push_deferred_img(slot, old.image, old.memory, old.alloc_bytes)) {
      slot->n_deferred_views--;
      vkDestroyImageView(w->device, view, NULL);
      vkDestroyImage(w->device, img, NULL);
      vkFreeMemory(w->device, mem, NULL);
      *out_err = "host OOM retiring aliased-attachment scratch image";
      return false;
    }
  }

  w->tex_vram_bytes += mr.size;
  slot->alias_scratch[dst_idx] = (vk_alias_scratch_t){
      .image = img,
      .memory = mem,
      .view = view,
      .vk_format = img_fmt,
      .view_format = view_fmt,
      .img_type = img_type,
      .view_type = view_type,
      .create_flags = cflags,
      .aspect_mask = aspect_mask,
      .sample_aspect = sample_aspect,
      .swizzle = swizzle,
      .cb_gen = 0ULL,
      .cached_enc_id = 0ULL,
      .cached_bk = NULL,
      .cached_base_level = 0u,
      .cached_base_slice = 0u,
      .width = width,
      .height = height,
      .depth = depth,
      .mip_levels = mip_levels,
      .array_layers = array_layers,
      .alloc_bytes = mr.size,
      .last_use_gen = ++slot->alias_scratch_gen,
  };
  *used_mask |= (1ULL << dst_idx);
  *out_sc = &slot->alias_scratch[dst_idx];
  return true;
}

static bool pass_atts_contains(const vk_render_enc_state_t *rs,
                               const vk_image_backing_t *bk,
                               uint32_t mip) {
  for (uint32_t a = 0u; a < rs->n_pass_atts; a++) {
    if (rs->pass_atts[a].bk == bk && rs->pass_atts[a].mip == mip) return true;
  }
  return false;
}

static void pass_atts_add(vk_pass_att_info_t *atts,
                          uint32_t *n_atts,
                          vk_image_backing_t *bk,
                          uint32_t mip,
                          VkImageLayout layout,
                          VkPipelineStageFlags2 stage,
                          VkAccessFlags2 access,
                          bool is_resolve,
                          bool is_ds) {
  if (!bk) return;
  for (uint32_t i = 0u; i < *n_atts; i++) {
    if (atts[i].bk == bk && atts[i].mip == mip) {
      atts[i].stage |= stage;
      atts[i].access |= access;
      if (!is_resolve) atts[i].is_resolve = false;
      if (is_ds) atts[i].is_ds = true;
      return;
    }
  }
  if (*n_atts < KIDO_VK_ALIAS_MAX_ATTS) {
    atts[(*n_atts)++] = (vk_pass_att_info_t){
        .bk = bk,
        .mip = mip,
        .layout = layout,
        .stage = stage,
        .access = access,
        .is_resolve = is_resolve,
        .is_ds = is_ds,
    };
  }
}

static bool vk_render_resolve_aliased_textures(vk_commit_ctx_t *ctx, const char **out_err) {
  worker_t *w = ctx->w;
  vk_cmd_slot_t *slot = ctx->slot;
  VkCommandBuffer cmd_buf = ctx->cmd_buf;
  vk_render_enc_state_t *rs = &ctx->rs;

  if (!rs->alias_state.may_split) return true;
  if (rs->cur_rpso_idx < 0 || (size_t)rs->cur_rpso_idx >= w->render_pipelines_cap) return true;
  const vk_render_pipeline_t *rpso = &w->render_pipelines[rs->cur_rpso_idx];

  uint32_t sampled_mask[2] = {0u, 0u};
  for (uint32_t i = 0u; i < rpso->vtx_spv.num_bindings; i++) {
    const kido_spv_binding_t *bd = &rpso->vtx_spv.bindings[i];
    if (bd->set == 0u &&
        (bd->desc_type == VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE ||
         bd->desc_type == VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER) &&
        bd->binding >= KMTL_VK_TEX_BINDING_BASE &&
        bd->binding < KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {
      sampled_mask[0] |= (1u << (bd->binding - KMTL_VK_TEX_BINDING_BASE));
    }
  }
  if (rpso->has_frag) {
    for (uint32_t i = 0u; i < rpso->frag_spv.num_bindings; i++) {
      const kido_spv_binding_t *bd = &rpso->frag_spv.bindings[i];
      if (bd->set == 1u &&
          (bd->desc_type == VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE ||
           bd->desc_type == VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER) &&
          bd->binding >= KMTL_VK_TEX_BINDING_BASE &&
          bd->binding < KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {
        sampled_mask[1] |= (1u << (bd->binding - KMTL_VK_TEX_BINDING_BASE));
      }
    }
  }

  kido_vk_alias_tex_desc_t bound_tex[2][KIDO_VK_ALIAS_MAX_TEX_SLOTS];
  memset(bound_tex, 0, sizeof(bound_tex));
  for (uint32_t st = 0u; st < 2u; st++) {
    for (uint32_t s = 0u; s < KMTL_VK_MAX_GFX_TEXTURES; s++) {
      ptrdiff_t tidx = rs->tex_idx[st][s];
      if (tidx < 0 || (size_t)tidx >= w->textures_cap) continue;
      const vk_texture_t *t = &w->textures[tidx];
      if (!t->active || !t->backing) continue;
      bound_tex[st][s] = (kido_vk_alias_tex_desc_t){
          .tex_id = t,
          .backing = t->backing,
          .base_level = t->base_level,
          .mip_levels = t->mip_levels,
          .sample_count = t->sample_count,
          .is_transient = t->backing->is_transient,
          .is_ycbcr_2p = t->pixfmt.is_ycbcr_2p,
      };
    }
  }

  kido_vk_alias_draw_plan_t plan;
  kido_vk_alias_plan_draw(&rs->alias_state, sampled_mask, bound_tex,
                          rs->att_refs, rs->n_att_refs, &plan);
  if (plan.need_clear_stale) {
    memset(rs->alias_tex_views, 0, sizeof(rs->alias_tex_views));
    rs->dirty_mask |= KMTL_DIRTY_VTX_DESC | KMTL_DIRTY_FRAG_DESC;
    rs->dirty_tex_mask[0] = ~0u;
    rs->dirty_tex_mask[1] = ~0u;
    return true;
  }
  if (!plan.need_split) return true;

  /* Verify continuation occlusion query capacity before ending the active render pass. */
  bool resume_occ = rs->occ_active && slot->occ_query_pool != VK_NULL_HANDLE;
  if (resume_occ &&
      (rs->occ_next_query >= KMTL_OCC_QUERY_CAP || rs->occ_rec_count >= KMTL_OCC_QUERY_CAP)) {
    *out_err = "occlusion query pool exhausted across aliased render pass split";
    return false;
  }

  /* Acquire all scratch images before ending the active pass so OOM/quota errors leave CB clean. */
  vk_alias_scratch_t *scratches[KIDO_VK_ALIAS_MAX_UNIQUE];
  uint32_t copy_mip_masks[KIDO_VK_ALIAS_MAX_UNIQUE];
  memset(scratches, 0, sizeof(scratches));
  memset(copy_mip_masks, 0, sizeof(copy_mip_masks));
  uint64_t used_mask = 0ULL;
  for (uint32_t u = 0u; u < plan.unique_count; u++) {
    const vk_texture_t *ut = (const vk_texture_t *)plan.unique_tex_ids[u];
    if (!slot_acquire_alias_scratch(w, slot, ut, &used_mask, &scratches[u], out_err)) {
      return false;
    }
  }

  /* Pause active occlusion query and end current render pass before copying aliased attachments. */
  if (resume_occ) {
    vkCmdEndQuery(cmd_buf, slot->occ_query_pool, rs->occ_cur_query);
    rs->occ_active = false;
  }
  if (rs->using_legacy_rp) {
    vkCmdEndRenderPass(cmd_buf);
  } else {
    w->pfn_cmd_end_rendering(cmd_buf);
  }

  /* Transition aliased source backings to TRANSFER_SRC and scratch mips from UNDEFINED to
   * TRANSFER_DST (preserving same-CB srcStageMask ordering so discarded CBs never corrupt
   * layout state, and copying only aliased mips on repeat splits within the same pass). */
  vk_barrier_batch_t pre_bb;
  vk_barrier_batch_init(&pre_bb);
  for (uint32_t u = 0u; u < plan.unique_count; u++) {
    const vk_texture_t *ut = (const vk_texture_t *)plan.unique_tex_ids[u];
    vk_alias_scratch_t *sc = scratches[u];
    uint32_t src_base_layer = (ut->backing->img_type == VK_IMAGE_TYPE_3D) ? 0u : ut->base_slice;
    bool same_cb = (sc->cb_gen == w->cb_record_gen);
    bool reuse_non_aliased = same_cb && sc->cached_enc_id == ctx->cur_enc_id &&
                             sc->cached_bk == ut->backing &&
                             sc->cached_base_level == ut->base_level &&
                             sc->cached_base_slice == src_base_layer;
    uint32_t alias_mip_mask = kido_vk_alias_tex_mip_mask(
        ut->backing, ut->base_level, ut->mip_levels, rs->att_refs, rs->n_att_refs);
    uint32_t all_mip_mask =
        (ut->mip_levels >= 32u) ? UINT32_MAX : ((1u << ut->mip_levels) - 1u);
    uint32_t cmask = (reuse_non_aliased && alias_mip_mask != 0u) ? alias_mip_mask : all_mip_mask;
    copy_mip_masks[u] = cmask;

    VkPipelineStageFlags2 sc_src_stage =
        same_cb ? (VK_PIPELINE_STAGE_2_VERTEX_SHADER_BIT |
                   VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT |
                   VK_PIPELINE_STAGE_2_TRANSFER_BIT)
                : VK_PIPELINE_STAGE_2_NONE;
    for (uint32_t m = 0u; m < ut->mip_levels; m++) {
      if ((cmask & (1u << m)) == 0u) continue;
      vk_barrier_image_access(w, cmd_buf, &pre_bb, ut->backing, ut->base_level + m, 1u,
                              VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                              VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                              VK_ACCESS_2_TRANSFER_READ_BIT,
                              false, ctx->cur_enc_id, false);
      if (pre_bb.n_img == KMTL_BARRIER_BATCH_CAP) vk_barrier_batch_flush(w, cmd_buf, &pre_bb);
      pre_bb.img[pre_bb.n_img++] = (VkImageMemoryBarrier2){
          .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER_2,
          .srcStageMask = sc_src_stage,
          .srcAccessMask = 0ULL,
          .dstStageMask = VK_PIPELINE_STAGE_2_TRANSFER_BIT,
          .dstAccessMask = VK_ACCESS_2_TRANSFER_WRITE_BIT,
          .oldLayout = VK_IMAGE_LAYOUT_UNDEFINED,
          .newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
          .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .image = sc->image,
          .subresourceRange = {
              .aspectMask = sc->aspect_mask,
              .baseMipLevel = m,
              .levelCount = 1u,
              .baseArrayLayer = 0u,
              .layerCount = sc->array_layers,
          },
      };
    }
  }
  vk_barrier_batch_flush(w, cmd_buf, &pre_bb);

  for (uint32_t u = 0u; u < plan.unique_count; u++) {
    const vk_texture_t *ut = (const vk_texture_t *)plan.unique_tex_ids[u];
    vk_alias_scratch_t *sc = scratches[u];
    uint32_t src_base_layer = (ut->backing->img_type == VK_IMAGE_TYPE_3D) ? 0u : ut->base_slice;
    uint32_t cmask = copy_mip_masks[u];
    for (uint32_t m = 0u; m < ut->mip_levels; m++) {
      if ((cmask & (1u << m)) == 0u) continue;
      uint32_t mw = ut->width >> m; if (!mw) mw = 1u;
      uint32_t mh = ut->height >> m; if (!mh) mh = 1u;
      uint32_t md = (ut->backing->img_type == VK_IMAGE_TYPE_3D) ? (ut->depth >> m) : 1u;
      if (!md) md = 1u;
      VkImageCopy ic = {
          .srcSubresource = {ut->backing->aspect_mask, ut->base_level + m, src_base_layer, sc->array_layers},
          .srcOffset = {0, 0, 0},
          .dstSubresource = {sc->aspect_mask, m, 0u, sc->array_layers},
          .dstOffset = {0, 0, 0},
          .extent = {mw, mh, md},
      };
      vkCmdCopyImage(cmd_buf, ut->backing->image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                     sc->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &ic);
    }
    sc->cb_gen = w->cb_record_gen;
    sc->cached_enc_id = ctx->cur_enc_id;
    sc->cached_bk = ut->backing;
    sc->cached_base_level = ut->base_level;
    sc->cached_base_slice = src_base_layer;
  }

  /* Transition copied scratch mips to SHADER_READ_ONLY_OPTIMAL, restore non-attachment copied
   * mips to SHADER_READ_ONLY_OPTIMAL, and restore/barrier EVERY active attachment (including
   * resolve targets, separate depth/stencil backings, and unsampled preserved attachments). */
  vk_barrier_batch_t post_bb;
  vk_barrier_batch_init(&post_bb);
  for (uint32_t u = 0u; u < plan.unique_count; u++) {
    const vk_texture_t *ut = (const vk_texture_t *)plan.unique_tex_ids[u];
    vk_alias_scratch_t *sc = scratches[u];
    uint32_t cmask = copy_mip_masks[u];
    for (uint32_t m = 0u; m < ut->mip_levels; m++) {
      if ((cmask & (1u << m)) == 0u) continue;
      if (post_bb.n_img == KMTL_BARRIER_BATCH_CAP) vk_barrier_batch_flush(w, cmd_buf, &post_bb);
      post_bb.img[post_bb.n_img++] = (VkImageMemoryBarrier2){
          .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER_2,
          .srcStageMask = VK_PIPELINE_STAGE_2_TRANSFER_BIT,
          .srcAccessMask = VK_ACCESS_2_TRANSFER_WRITE_BIT,
          .dstStageMask = VK_PIPELINE_STAGE_2_VERTEX_SHADER_BIT | VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT,
          .dstAccessMask = VK_ACCESS_2_SHADER_SAMPLED_READ_BIT,
          .oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
          .newLayout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
          .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .image = sc->image,
          .subresourceRange = {
              .aspectMask = sc->aspect_mask,
              .baseMipLevel = m,
              .levelCount = 1u,
              .baseArrayLayer = 0u,
              .layerCount = sc->array_layers,
          },
      };
      uint32_t amip = ut->base_level + m;
      if (!pass_atts_contains(rs, ut->backing, amip)) {
        vk_barrier_image_access(w, cmd_buf, &post_bb, ut->backing, amip, 1u,
                                VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
                                VK_PIPELINE_STAGE_2_VERTEX_SHADER_BIT |
                                    VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT,
                                VK_ACCESS_2_SHADER_SAMPLED_READ_BIT,
                                false, ctx->cur_enc_id, false);
      }
    }
  }
  for (uint32_t a = 0u; a < rs->n_pass_atts; a++) {
    const vk_pass_att_info_t *att = &rs->pass_atts[a];
    vk_barrier_image_access(w, cmd_buf, &post_bb, att->bk, att->mip, 1u, att->layout,
                            att->stage, att->access, true, ctx->cur_enc_id, false);
  }
  vk_barrier_batch_flush(w, cmd_buf, &post_bb);

  /* Re-begin render pass preserving all attachment contents via LOAD_OP_LOAD. */
  if (rs->using_legacy_rp) {
    VkAttachmentLoadOp l_loads[KMTL_MAX_COLOR_ATTACHMENTS];
    VkAttachmentStoreOp l_stores[KMTL_MAX_COLOR_ATTACHMENTS];
    VkClearValue zero_clears[KMTL_MAX_COLOR_ATTACHMENTS + 1u];
    memset(zero_clears, 0, sizeof(zero_clears));
    for (uint32_t i = 0u; i < KMTL_MAX_COLOR_ATTACHMENTS; i++) {
      l_loads[i] = VK_ATTACHMENT_LOAD_OP_LOAD;
      l_stores[i] = VK_ATTACHMENT_STORE_OP_STORE;
    }
    VkAttachmentLoadOp dload = rs->has_depth ? VK_ATTACHMENT_LOAD_OP_LOAD : VK_ATTACHMENT_LOAD_OP_DONT_CARE;
    VkAttachmentStoreOp dstore = rs->has_depth ? VK_ATTACHMENT_STORE_OP_STORE : VK_ATTACHMENT_STORE_OP_DONT_CARE;
    VkAttachmentLoadOp sload = rs->has_stencil ? VK_ATTACHMENT_LOAD_OP_LOAD : VK_ATTACHMENT_LOAD_OP_DONT_CARE;
    VkAttachmentStoreOp sstore = rs->has_stencil ? VK_ATTACHMENT_STORE_OP_STORE : VK_ATTACHMENT_STORE_OP_DONT_CARE;
    if (!begin_fbfetch_legacy_render_pass(
            w, slot, cmd_buf, rs->eff_color_count, rs->legacy_color_fmts, l_loads, l_stores,
            rs->legacy_depth_fmt, dload, dstore, rs->legacy_stencil_fmt, sload, sstore,
            rs->legacy_sample_count, rs->legacy_fb_count, rs->legacy_fb_views, zero_clears,
            rs->rt_w, rs->rt_h, rs->layer_count, out_err)) {
      return false;
    }
  } else {
    VkRenderingInfo ri = {
        .sType = VK_STRUCTURE_TYPE_RENDERING_INFO,
        .renderArea = {{0, 0}, {rs->rt_w, rs->rt_h}},
        .layerCount = rs->layer_count,
        .colorAttachmentCount = rs->eff_color_count,
        .pColorAttachments = rs->eff_color_count ? rs->reopen_color_atts : NULL,
        .pDepthAttachment = rs->has_depth ? &rs->reopen_depth_att : NULL,
        .pStencilAttachment = rs->has_stencil ? &rs->reopen_stencil_att : NULL,
    };
    w->pfn_cmd_begin_rendering(cmd_buf, &ri);
  }

  /* Resume occlusion query with a continuation query that accumulates into the guest slot. */
  if (resume_occ) {
    uint32_t qidx = rs->occ_next_query++;
    vkCmdBeginQuery(cmd_buf, slot->occ_query_pool, qidx, rs->occ_cur_qflags);
    rs->occ_active = true;
    rs->occ_cur_query = qidx;
    rs->occ_has_continuations = true;
    rs->occ_rec_qidx[rs->occ_rec_count] = qidx;
    rs->occ_rec_buf[rs->occ_rec_count] = rs->occ_cur_buf;
    rs->occ_rec_off[rs->occ_rec_count] = rs->occ_cur_off;
    rs->occ_rec_mode[rs->occ_rec_count] = rs->occ_cur_mode;
    rs->occ_rec_is_cont[rs->occ_rec_count] = true;
    rs->occ_rec_count++;
  }

  /* Bind scratch override views for aliased slots and force full dynamic state rebind. */
  memset(rs->alias_tex_views, 0, sizeof(rs->alias_tex_views));
  for (uint32_t st = 0u; st < 2u; st++) {
    uint32_t amask = rs->alias_state.active_alias_mask[st];
    for (uint32_t s = 0u; s < KMTL_VK_MAX_GFX_TEXTURES; s++) {
      if ((amask & (1u << s)) == 0u) continue;
      int8_t u = plan.slot_to_unique[st][s];
      if (u >= 0 && (uint32_t)u < plan.unique_count) {
        rs->alias_tex_views[st][s] = scratches[u]->view;
      }
    }
  }
  w->alias_pass_split_count++;
  w->stats.alias_pass_splits++;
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
  ctx->any_gpu_cmd = true;
  return true;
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

void vk_cmd_record_end_render(vk_commit_ctx_t *ctx) {
  worker_t *w = ctx->w;
  vk_cmd_slot_t *slot = ctx->slot;
  VkCommandBuffer cmd_buf = ctx->cmd_buf;
  vk_render_enc_state_t *rs = &ctx->rs;

  if (rs->occ_active && slot->occ_query_pool) {
    vkCmdEndQuery(cmd_buf, slot->occ_query_pool, rs->occ_cur_query);
    rs->occ_active = false;
  }
  if (rs->using_legacy_rp) {
    vkCmdEndRenderPass(cmd_buf);
  } else {
    w->pfn_cmd_end_rendering(cmd_buf);
  }
  /* Emit deferred MSAA resolve pass once at final END_ENCODER (never on intermediate splits). */
  if (rs->has_deferred_resolve && !rs->using_legacy_rp) {
    vk_barrier_batch_t res_bb;
    vk_barrier_batch_init(&res_bb);
    for (uint32_t a = 0u; a < rs->n_pass_atts; a++) {
      const vk_pass_att_info_t *att = &rs->pass_atts[a];
      vk_barrier_image_access(w, cmd_buf, &res_bb, att->bk, att->mip, 1u, att->layout,
                              att->stage, att->access, true, ctx->cur_enc_id, false);
    }
    vk_barrier_batch_flush(w, cmd_buf, &res_bb);
    VkRenderingInfo rri = {
        .sType = VK_STRUCTURE_TYPE_RENDERING_INFO,
        .renderArea = {{0, 0}, {rs->rt_w, rs->rt_h}},
        .layerCount = rs->layer_count,
        .colorAttachmentCount = rs->eff_color_count,
        .pColorAttachments = rs->eff_color_count ? rs->resolve_color_atts : NULL,
        .pDepthAttachment =
            (rs->has_depth && rs->resolve_depth_att.resolveMode != VK_RESOLVE_MODE_NONE)
                ? &rs->resolve_depth_att
                : NULL,
        .pStencilAttachment =
            (rs->has_stencil && rs->resolve_stencil_att.resolveMode != VK_RESOLVE_MODE_NONE)
                ? &rs->resolve_stencil_att
                : NULL,
    };
    w->pfn_cmd_begin_rendering(cmd_buf, &rri);
    w->pfn_cmd_end_rendering(cmd_buf);
  }
  if (rs->occ_rec_count > 0u && slot->occ_query_pool) {
    if (!rs->occ_has_continuations) {
      vk_barrier_batch_t occ_batch;
      vk_barrier_batch_init(&occ_batch);
      for (uint32_t qi = 0u; qi < rs->occ_rec_count; qi++) {
        ptrdiff_t bidx = rs->occ_rec_buf[qi];
        if (bidx >= 0 && (size_t)bidx < w->buffers_cap && w->buffers[bidx].active) {
          vk_barrier_buf_access(w, cmd_buf, &occ_batch, &w->buffers[bidx],
                                VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                                VK_ACCESS_2_TRANSFER_WRITE_BIT,
                                true, ctx->cur_enc_id, false);
        }
      }
      vk_barrier_batch_flush(w, cmd_buf, &occ_batch);
      for (uint32_t qi = 0u; qi < rs->occ_rec_count; qi++) {
        ptrdiff_t bidx = rs->occ_rec_buf[qi];
        if (bidx >= 0 && (size_t)bidx < w->buffers_cap && w->buffers[bidx].active) {
          vkCmdCopyQueryPoolResults(
              cmd_buf, slot->occ_query_pool, rs->occ_rec_qidx[qi], 1u,
              w->buffers[bidx].buffer, rs->occ_rec_off[qi], sizeof(uint64_t),
              VK_QUERY_RESULT_64_BIT | VK_QUERY_RESULT_WAIT_BIT);
        }
      }
    } else {
      /* Accumulate split occlusion query segments into each guest visibility result slot. */
      if (!vk_commit_flush_chunk(ctx)) {
        ctx->bad = true;
        ctx->gpu_fatal = true;
        ctx->bad_reason = "occlusion query continuation flush failed";
      } else {
        uint64_t qvals[KMTL_OCC_QUERY_CAP];
        memset(qvals, 0, sizeof(qvals));
        uint32_t qcount = rs->occ_next_query;
        if (qcount > KMTL_OCC_QUERY_CAP) qcount = KMTL_OCC_QUERY_CAP;
        if (qcount > 0u &&
            vkGetQueryPoolResults(w->device, slot->occ_query_pool, 0u, qcount,
                                  (size_t)qcount * sizeof(uint64_t), qvals, sizeof(uint64_t),
                                  VK_QUERY_RESULT_64_BIT | VK_QUERY_RESULT_WAIT_BIT) != VK_SUCCESS) {
          ctx->bad = true;
          ctx->gpu_fatal = true;
          ctx->bad_reason = "vkGetQueryPoolResults failed for split occlusion query";
        } else {
          kido_vk_occ_seg_t segs[KMTL_OCC_QUERY_CAP];
          kido_vk_occ_slot_result_t slots_out[KMTL_OCC_QUERY_CAP];
          for (uint32_t qi = 0u; qi < rs->occ_rec_count; qi++) {
            segs[qi] = (kido_vk_occ_seg_t){
                .qidx = rs->occ_rec_qidx[qi],
                .buf_idx = rs->occ_rec_buf[qi],
                .buf_off = rs->occ_rec_off[qi],
                .mode = rs->occ_rec_mode[qi],
                .is_continuation = rs->occ_rec_is_cont[qi],
            };
          }
          uint32_t n_slots = kido_vk_occ_accumulate_segments(
              segs, rs->occ_rec_count, qvals, qcount, KMTL_VISIBILITY_MODE_BOOLEAN,
              slots_out, KMTL_OCC_QUERY_CAP);
          vk_barrier_batch_t occ_batch;
          vk_barrier_batch_init(&occ_batch);
          for (uint32_t si = 0u; si < n_slots; si++) {
            ptrdiff_t bidx = (ptrdiff_t)slots_out[si].buf_idx;
            if (bidx >= 0 && (size_t)bidx < w->buffers_cap && w->buffers[bidx].active) {
              vk_barrier_buf_access(w, cmd_buf, &occ_batch, &w->buffers[bidx],
                                    VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                                    VK_ACCESS_2_TRANSFER_WRITE_BIT,
                                    true, ctx->cur_enc_id, false);
            }
          }
          vk_barrier_batch_flush(w, cmd_buf, &occ_batch);
          for (uint32_t si = 0u; si < n_slots; si++) {
            ptrdiff_t bidx = (ptrdiff_t)slots_out[si].buf_idx;
            if (bidx >= 0 && (size_t)bidx < w->buffers_cap && w->buffers[bidx].active) {
              vkCmdUpdateBuffer(cmd_buf, w->buffers[bidx].buffer, slots_out[si].buf_off,
                                sizeof(uint64_t), &slots_out[si].value);
              ctx->any_gpu_cmd = true;
            }
          }
        }
      }
    }
  }
  rs->active = false;
  rs->using_legacy_rp = false;
  rs->cur_rpso_idx = -1;
  comp_hw_invalidate_pc(&ctx->comp_hw);
}

bool vk_cmd_record_render(vk_commit_ctx_t *ctx,
                          const struct kmtl_cmd_hdr *hdr,
                          const uint8_t *rec,
                          size_t next_pos) {
  worker_t *w = ctx->w;
  const struct kmtl_req_hdr *req = ctx->req;
  const uint8_t *stream = ctx->stream;
  uint32_t stream_len = ctx->stream_len;
  vk_cmd_slot_t *slot = ctx->slot;
  VkCommandBuffer cmd_buf = ctx->cmd_buf;
  vk_render_enc_state_t *rs = &ctx->rs;

  switch (hdr->op) {
  case KMTL_CMD_BEGIN_RENDER_PASS: {
    comp_hw_invalidate_pc(&ctx->comp_hw);
    /* Compute cumulative setBytes + unaligned-buffer staging needed by this render pass so we flush before beginRendering. */
    uint64_t rp_need_stage = 0ULL;
    {
      size_t sscan = next_pos;
      bool rp_has_unaligned = false;
      const vk_render_pipeline_t *scan_rpso = NULL;
      uint32_t unaligned_vtx_mask = 0u;
      uint32_t unaligned_frag_mask = 0u;
      uint64_t ubo_align = w->props.limits.minUniformBufferOffsetAlignment;
      if (ubo_align < 1ULL) ubo_align = 1ULL;
      uint64_t min_check_align = (w->staging_align > ubo_align) ? w->staging_align : ubo_align;
      while (sscan < stream_len) {
        struct kmtl_cmd_hdr sh;
        memcpy(&sh, stream + sscan, sizeof(sh));
        const uint8_t *srec = stream + sscan;
        sscan += sh.size;
        if (sh.op == KMTL_CMD_END_ENCODER) break;
        if (sh.op == KMTL_CMD_SET_RENDER_PIPELINE) {
          struct kmtl_cmd_set_state st;
          memcpy(&st, srec, sizeof(st));
          scan_rpso = find_render_pipeline(w, st.state_handle, req->client_id);
        } else if (sh.op == KMTL_CMD_SET_VERTEX_BYTES || sh.op == KMTL_CMD_SET_FRAGMENT_BYTES) {
          struct kmtl_cmd_set_bytes sb;
          memcpy(&sb, srec, sizeof(sb));
          rp_need_stage = align_up(rp_need_stage, ctx->g_bytes_align) + sb.length;
          if (sb.index < KMTL_MAX_BUFFER_SLOTS) {
            if (sh.op == KMTL_CMD_SET_VERTEX_BYTES) unaligned_vtx_mask &= ~(1u << sb.index);
            else unaligned_frag_mask &= ~(1u << sb.index);
          }
        } else if (sh.op == KMTL_CMD_SET_VERTEX_BUFFER || sh.op == KMTL_CMD_SET_FRAGMENT_BUFFER) {
          struct kmtl_cmd_set_buffer sb;
          memcpy(&sb, srec, sizeof(sb));
          if (sb.index < KMTL_MAX_BUFFER_SLOTS) {
            bool unal = (sb.buf_handle != 0ULL && min_check_align > 1ULL &&
                         ((w->staging_align > 1ULL && (sb.offset % w->staging_align) != 0ULL) ||
                          (ubo_align > 1ULL && (sb.offset % ubo_align) != 0ULL)));
            if (sh.op == KMTL_CMD_SET_VERTEX_BUFFER) {
              if (unal) unaligned_vtx_mask |= (1u << sb.index);
              else unaligned_vtx_mask &= ~(1u << sb.index);
            } else {
              if (unal) unaligned_frag_mask |= (1u << sb.index);
              else unaligned_frag_mask &= ~(1u << sb.index);
            }
          }
        } else if (sh.op == KMTL_CMD_SET_VERTEX_BUFFER_OFFSET ||
                   sh.op == KMTL_CMD_SET_FRAGMENT_BUFFER_OFFSET) {
          struct kmtl_cmd_set_buffer_offset sb;
          memcpy(&sb, srec, sizeof(sb));
          if (sb.index < KMTL_MAX_BUFFER_SLOTS) {
            bool unal = (min_check_align > 1ULL &&
                         ((w->staging_align > 1ULL && (sb.offset % w->staging_align) != 0ULL) ||
                          (ubo_align > 1ULL && (sb.offset % ubo_align) != 0ULL)));
            if (sh.op == KMTL_CMD_SET_VERTEX_BUFFER_OFFSET) {
              if (unal) unaligned_vtx_mask |= (1u << sb.index);
              else unaligned_vtx_mask &= ~(1u << sb.index);
            } else {
              if (unal) unaligned_frag_mask |= (1u << sb.index);
              else unaligned_frag_mask &= ~(1u << sb.index);
            }
          }
        } else if (!rp_has_unaligned &&
                   (sh.op == KMTL_CMD_DRAW_PRIMITIVES ||
                    sh.op == KMTL_CMD_DRAW_INDEXED_PRIMITIVES ||
                    sh.op == KMTL_CMD_DRAW_PRIMITIVES_INDIRECT ||
                    sh.op == KMTL_CMD_DRAW_INDEXED_PRIMITIVES_INDIRECT)) {
          if (!scan_rpso) {
            if ((unaligned_vtx_mask | unaligned_frag_mask) != 0u) rp_has_unaligned = true;
          } else {
            uint32_t vmask = unaligned_vtx_mask & scan_rpso->vtx_spv.buf_mask[0];
            uint32_t fmask = scan_rpso->has_frag
                                 ? (unaligned_frag_mask & scan_rpso->frag_spv.buf_mask[1])
                                 : 0u;
            for (uint32_t bi = 0u; !rp_has_unaligned && vmask && bi < scan_rpso->vtx_spv.num_bindings; bi++) {
              const kido_spv_binding_t *bd = &scan_rpso->vtx_spv.bindings[bi];
              if (bd->set == 0u && bd->binding < KMTL_MAX_BUFFER_SLOTS &&
                  (vmask & (1u << bd->binding)) &&
                  (bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER ||
                   bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER)) {
                if (!kido_vk_uses_ptr_pc_subalign(scan_rpso->vtx_is_binary,
                                                  scan_rpso->vtx_spv.has_push_constants,
                                                  scan_rpso->vtx_immediate_size > 0u,
                                                  bd->desc_type, bd->binding, w->staging_align)) {
                  rp_has_unaligned = true;
                }
              }
            }
            for (uint32_t bi = 0u; !rp_has_unaligned && fmask && bi < scan_rpso->frag_spv.num_bindings; bi++) {
              const kido_spv_binding_t *bd = &scan_rpso->frag_spv.bindings[bi];
              if (bd->set == 1u && bd->binding < KMTL_MAX_BUFFER_SLOTS &&
                  (fmask & (1u << bd->binding)) &&
                  (bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER ||
                   bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER)) {
                if (!kido_vk_uses_ptr_pc_subalign(scan_rpso->frag_is_binary,
                                                  scan_rpso->frag_spv.has_push_constants,
                                                  false, bd->desc_type, bd->binding,
                                                  w->staging_align)) {
                  rp_has_unaligned = true;
                }
              }
            }
          }
        }
      }
      if (rp_has_unaligned) {
        rp_need_stage = align_up(rp_need_stage, ctx->g_bytes_align) + 3ULL * KIDO_VK_ALIGN_WIN_MAX;
      }
    }
    uint64_t aligned_cur = align_up(ctx->staging_cursor, ctx->g_bytes_align);
    bool stage_tight = (ctx->staging_cursor >= w->slot_staging_bytes / 2u) ||
                       (rp_need_stage > 0ULL &&
                        (aligned_cur > w->slot_staging_bytes ||
                         rp_need_stage > w->slot_staging_bytes - aligned_cur));
    /* Flush before starting a render pass if staging budget is tight or small-GPU chunk cap reached. */
    bool split_rp = stage_tight ||
                    (w->max_chunk_dispatches > 0 && ctx->chunk_dispatches >= w->max_chunk_dispatches);
    if (ctx->any_gpu_cmd && split_rp) {
      if (!vk_commit_flush_chunk_async(ctx)) {
        ctx->bad = true;
        ctx->gpu_fatal = true;
        ctx->bad_reason = "intermediate command buffer chunk flush failed";
        return true;
      }
      slot = ctx->slot;
      cmd_buf = ctx->cmd_buf;
    } else if (!ctx->any_gpu_cmd && stage_tight) {
      /* No prior GPU commands reference earlier setBytes staging (e.g. empty compute encoder). */
      kido_vk_align_cache_reset(&slot->align_cache);
      sb_cache_reset(&ctx->sb_cache);
      ctx->bound_bytes_cached_mask = 0u;
      ctx->bound_bytes_ro_mask = 0u;
      ctx->staging_cursor = 0ULL;
    }
    ctx->cur_enc_id++;

    /* Hoist provably read-only unaligned GPU-dirty/device-local buffers into slot->staging_buf
       before vkCmdBeginRendering so draw-time descriptor binding never stalls on fence drains. */
    if (!vk_rp_hoist_readonly_unaligned(ctx, next_pos)) {
      return true;
    }
    slot = ctx->slot;
    cmd_buf = ctx->cmd_buf;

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
    bool rp_may_split = false;
    vk_barrier_batch_t rp_batch;
    vk_barrier_batch_init(&rp_batch);
    {
      size_t scan = next_pos;
      uint32_t storage_mask[2] = {0u, 0u};
      uint32_t sampled_mask[2] = {0u, 0u};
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
              } else if (bd->set == 0u &&
                         (bd->desc_type == VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE ||
                          bd->desc_type == VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER) &&
                         bd->binding >= KMTL_VK_TEX_BINDING_BASE &&
                         bd->binding < KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {
                sampled_mask[0] |= (1u << (bd->binding - KMTL_VK_TEX_BINDING_BASE));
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
                } else if (bd->set == 1u &&
                           (bd->desc_type == VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE ||
                            bd->desc_type == VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER) &&
                           bd->binding >= KMTL_VK_TEX_BINDING_BASE &&
                           bd->binding < KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {
                  sampled_mask[1] |= (1u << (bd->binding - KMTL_VK_TEX_BINDING_BASE));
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
      scan = next_pos;
      while (scan < stream_len && !ctx->bad) {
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
          if (!t || !t->backing || t->last_touch_gen != ctx->touch_gen) continue;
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
                ctx->bad = true;
                ctx->gpu_fatal = ctx->did_intermediate_flush || w->aux_gpu_fault;
                ctx->bad_reason = "deferred texture clear failed before render pass";
                break;
              }
              rp_accum_tex_sync(w, cmd_buf, &rp_batch, tex_ents, &n_tex_ents, 128u,
                                t->backing, amip, want, dst_stage, dst_access, is_stor, ctx->cur_enc_id);
            } else if (((sampled_mask[st] & (1u << c.index)) != 0u) &&
                       !t->backing->is_transient && !t->pixfmt.is_ycbcr_2p &&
                       t->sample_count == 1u) {
              rp_may_split = true;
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
                              (size_t)bidx, bstage, bacc, bwr, ctx->cur_enc_id);
          }
        } else if (sh.op == KMTL_CMD_DRAW_INDEXED_PRIMITIVES) {
          struct kmtl_cmd_draw_indexed c;
          memcpy(&c, srec, sizeof(c));
          ptrdiff_t ibidx = find_buffer_idx(w, c.index_buf_handle, req->client_id);
          if (ibidx >= 0) {
            rp_accum_buf_sync(w, cmd_buf, &rp_batch, buf_ents, &n_buf_ents, 128u,
                              (size_t)ibidx, VK_PIPELINE_STAGE_2_VERTEX_INPUT_BIT,
                              VK_ACCESS_2_INDEX_READ_BIT, false, ctx->cur_enc_id);
          }
        } else if (sh.op == KMTL_CMD_DRAW_PRIMITIVES_INDIRECT) {
          struct kmtl_cmd_draw_indirect c;
          memcpy(&c, srec, sizeof(c));
          ptrdiff_t ibidx = find_buffer_idx(w, c.buf_handle, req->client_id);
          if (ibidx >= 0) {
            rp_accum_buf_sync(w, cmd_buf, &rp_batch, buf_ents, &n_buf_ents, 128u,
                              (size_t)ibidx, VK_PIPELINE_STAGE_2_DRAW_INDIRECT_BIT,
                              VK_ACCESS_2_INDIRECT_COMMAND_READ_BIT, false, ctx->cur_enc_id);
          }
        } else if (sh.op == KMTL_CMD_DRAW_INDEXED_PRIMITIVES_INDIRECT) {
          struct kmtl_cmd_draw_indexed_indirect c;
          memcpy(&c, srec, sizeof(c));
          ptrdiff_t idx_b = find_buffer_idx(w, c.index_buf_handle, req->client_id);
          ptrdiff_t ind_b = find_buffer_idx(w, c.indirect_buf_handle, req->client_id);
          if (idx_b >= 0) {
            rp_accum_buf_sync(w, cmd_buf, &rp_batch, buf_ents, &n_buf_ents, 128u,
                              (size_t)idx_b, VK_PIPELINE_STAGE_2_VERTEX_INPUT_BIT,
                              VK_ACCESS_2_INDEX_READ_BIT, false, ctx->cur_enc_id);
          }
          if (ind_b >= 0) {
            rp_accum_buf_sync(w, cmd_buf, &rp_batch, buf_ents, &n_buf_ents, 128u,
                              (size_t)ind_b, VK_PIPELINE_STAGE_2_DRAW_INDIRECT_BIT,
                              VK_ACCESS_2_INDIRECT_COMMAND_READ_BIT, false, ctx->cur_enc_id);
          }
        }
      }
      for (uint32_t i = 0u; i < n_tex_ents && !ctx->bad; i++) {
        vk_barrier_image_access(w, cmd_buf, &rp_batch, tex_ents[i].bk, tex_ents[i].mip, 1u,
                                tex_ents[i].layout, tex_ents[i].stage, tex_ents[i].access,
                                tex_ents[i].is_write, ctx->cur_enc_id, false);
      }
      for (uint32_t i = 0u; i < n_buf_ents && !ctx->bad; i++) {
        vk_barrier_buf_access(w, cmd_buf, &rp_batch, &w->buffers[buf_ents[i].bidx],
                              buf_ents[i].stage, buf_ents[i].access, buf_ents[i].is_write,
                              ctx->cur_enc_id, false);
      }
    }
    if (ctx->bad) return true;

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
    VkRenderingAttachmentInfo resolve_color_atts[KMTL_MAX_COLOR_ATTACHMENTS];
    VkImageView pass_color_views[KMTL_MAX_COLOR_ATTACHMENTS] = {0};
    VkImageLayout pass_color_layouts[KMTL_MAX_COLOR_ATTACHMENTS] = {0};
    vk_pass_att_info_t pass_atts[KIDO_VK_ALIAS_MAX_ATTS];
    uint32_t n_pass_atts = 0u;
    bool has_deferred_resolve = false;
    memset(resolve_color_atts, 0, sizeof(resolve_color_atts));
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
      resolve_color_atts[i].sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO;
    }
    for (uint32_t i = 0; i < eff_color_count && !ctx->bad; i++) {
      memset(&color_atts[i], 0, sizeof(color_atts[i]));
      color_atts[i].sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO;
      if (cas[i].tex_handle == 0) {
        color_atts[i].imageView = VK_NULL_HANDLE;
        continue;
      }
      vk_texture_t *t = find_texture(w, cas[i].tex_handle, req->client_id);
      pass_sample_count = t->sample_count;
      if (rp_may_split && t->backing->is_transient &&
          !ensure_transient_backing_storable(w, slot, t->backing)) {
        ctx->bad = true;
        ctx->bad_status = KMTL_ERR_NOMEM;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        ctx->bad_reason = "failed materializing transient color attachment for split render pass";
        break;
      }
      uint32_t amip = t->base_level + cas[i].level;
      uint32_t alayer = (t->mtl_texture_type == 7u) ? cas[i].depth_plane : (t->base_slice + cas[i].slice);
      VkAttachmentLoadOp lop = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
      VkAttachmentStoreOp orig_sop = VK_ATTACHMENT_STORE_OP_STORE;
      bool wants_res = false;
      (void)kido_vk_map_load_op(cas[i].load_action, &lop);
      (void)kido_vk_map_store_op(cas[i].store_action, &orig_sop, &wants_res);
      VkAttachmentStoreOp sop = rp_may_split ? VK_ATTACHMENT_STORE_OP_STORE : orig_sop;
      bool full_cov = backing_region_covers_full_mip(
          t->backing, amip, 0u, 0u, (t->mtl_texture_type == 7u) ? cas[i].depth_plane : 0u,
          rt_w, rt_h, (t->mtl_texture_type == 7u) ? layer_count : 1u,
          alayer, layer_count, VK_IMAGE_ASPECT_COLOR_BIT);
      bool color_pending_clear = (t->backing->needs_clear_mip_mask & (1u << amip)) != 0u;
      bool color_transient_uninit = t->backing->is_transient && t->backing->transient_needs_init;
      bool promoted_zero_clear = false;
      if (lop != VK_ATTACHMENT_LOAD_OP_CLEAR &&
          (color_transient_uninit ||
           (lop == VK_ATTACHMENT_LOAD_OP_DONT_CARE && color_pending_clear))) {
        lop = VK_ATTACHMENT_LOAD_OP_CLEAR;
        promoted_zero_clear = true;
      }
      if (lop == VK_ATTACHMENT_LOAD_OP_CLEAR && full_cov) {
        /* Only clear pending zero-init state when STORE_OP_STORE actually writes back to VRAM;
         * on TBDR GPUs, STORE_OP_DONT_CARE discards tile memory and leaves VRAM untouched. */
        if (sop == VK_ATTACHMENT_STORE_OP_STORE) {
          t->backing->needs_clear_mip_mask &= ~(1u << amip);
          if (t->backing->is_transient && orig_sop == VK_ATTACHMENT_STORE_OP_STORE) {
            t->backing->transient_needs_init = false;
          }
        }
      } else if (!cmd_ensure_backing_cleared(w, cmd_buf, t->backing, amip, 1u, slot)) {
        ctx->bad = true;
        ctx->gpu_fatal = ctx->did_intermediate_flush || w->aux_gpu_fault;
        ctx->bad_reason = "deferred clear failed for color attachment";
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
                                cstage, cacc, true, ctx->cur_enc_id, false);
        pass_atts_add(pass_atts, &n_pass_atts, t->backing, amip, color_att_layout,
                      cstage, cacc, false, false);
      }
      VkImageView view = get_or_create_attachment_view(w, t, cas[i].level, cas[i].slice, cas[i].depth_plane,
                                                       layer_count, VK_IMAGE_ASPECT_COLOR_BIT, slot);
      if (view == VK_NULL_HANDLE) {
        ctx->bad = true;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        ctx->bad_reason = "failed creating color attachment view";
        break;
      }
      pass_color_views[i] = view;
      pass_color_layouts[i] = color_att_layout;

      color_atts[i].imageView = view;
      color_atts[i].imageLayout = color_att_layout;
      color_atts[i].loadOp = lop;
      color_atts[i].storeOp = sop;
      if (promoted_zero_clear) {
        memset(&color_atts[i].clearValue, 0, sizeof(color_atts[i].clearValue));
      } else if (t->pixfmt.is_uint) {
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
        kido_vk_a8_clear_rgba(cas[i].clear_r, cas[i].clear_g, cas[i].clear_b, cas[i].clear_a,
                              t->pixfmt.is_a8_swizzle, color_atts[i].clearValue.color.float32);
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
          ctx->bad = true;
          ctx->gpu_fatal = ctx->did_intermediate_flush || w->aux_gpu_fault;
          ctx->bad_reason = "deferred clear failed for color resolve attachment";
          break;
        }
        vk_barrier_image_access(w, cmd_buf, &rp_batch, rt->backing, rmip, 1u,
                                VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL,
                                VK_PIPELINE_STAGE_2_COLOR_ATTACHMENT_OUTPUT_BIT,
                                VK_ACCESS_2_COLOR_ATTACHMENT_WRITE_BIT,
                                true, ctx->cur_enc_id, false);
        pass_atts_add(pass_atts, &n_pass_atts, rt->backing, rmip,
                      VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL,
                      VK_PIPELINE_STAGE_2_COLOR_ATTACHMENT_OUTPUT_BIT,
                      VK_ACCESS_2_COLOR_ATTACHMENT_WRITE_BIT,
                      true, false);
        VkImageView rview = get_or_create_attachment_view(w, rt, cas[i].resolve_level, cas[i].resolve_slice,
                                                          cas[i].resolve_depth_plane, layer_count,
                                                          VK_IMAGE_ASPECT_COLOR_BIT, slot);
        if (rview == VK_NULL_HANDLE) {
          ctx->bad = true;
          ctx->gpu_fatal = ctx->did_intermediate_flush;
          ctx->bad_reason = "failed creating resolve attachment view";
          break;
        }
        if (rp_may_split && !rp_use_legacy_rp) {
          resolve_color_atts[i] = color_atts[i];
          resolve_color_atts[i].loadOp = VK_ATTACHMENT_LOAD_OP_LOAD;
          resolve_color_atts[i].storeOp = orig_sop;
          resolve_color_atts[i].resolveMode = VK_RESOLVE_MODE_AVERAGE_BIT;
          resolve_color_atts[i].resolveImageView = rview;
          resolve_color_atts[i].resolveImageLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;
          has_deferred_resolve = true;
        } else {
          color_atts[i].resolveMode = VK_RESOLVE_MODE_AVERAGE_BIT;
          color_atts[i].resolveImageView = rview;
          color_atts[i].resolveImageLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;
        }
      }
    }
    if (ctx->bad) return true;

    VkRenderingAttachmentInfo depth_att = {.sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO};
    VkRenderingAttachmentInfo stencil_att = {.sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO};
    VkRenderingAttachmentInfo resolve_depth_att = {.sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO};
    VkRenderingAttachmentInfo resolve_stencil_att = {.sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO};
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
    bool promoted_depth_zero_clear = false;
    bool promoted_stencil_zero_clear = false;
    bool promote_stencil_store = false;

    if (has_depth) {
      vk_texture_t *dt = find_texture(w, rp.depth.tex_handle, req->client_id);
      pass_sample_count = dt->sample_count;
      if (rp_may_split && dt->backing->is_transient &&
          !ensure_transient_backing_storable(w, slot, dt->backing)) {
        ctx->bad = true;
        ctx->bad_status = KMTL_ERR_NOMEM;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        ctx->bad_reason = "failed materializing transient depth attachment for split render pass";
        return true;
      }
      uint32_t amip = dt->base_level + rp.depth.level;
      uint32_t alayer = (dt->mtl_texture_type == 7u) ? rp.depth.depth_plane : (dt->base_slice + rp.depth.slice);
      VkAttachmentLoadOp lop = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
      VkAttachmentStoreOp orig_sop = VK_ATTACHMENT_STORE_OP_DONT_CARE;
      bool wants_res = false;
      (void)kido_vk_map_load_op(rp.depth.load_action, &lop);
      (void)kido_vk_map_store_op(rp.depth.store_action, &orig_sop, &wants_res);
      VkAttachmentStoreOp sop = rp_may_split ? VK_ATTACHMENT_STORE_OP_STORE : orig_sop;
      bool depth_pending_clear = (dt->backing->needs_clear_mip_mask & (1u << amip)) != 0u;
      bool depth_transient_uninit = dt->backing->is_transient && dt->backing->transient_needs_init;
      if (lop != VK_ATTACHMENT_LOAD_OP_CLEAR &&
          (depth_transient_uninit ||
           (lop == VK_ATTACHMENT_LOAD_OP_DONT_CARE && depth_pending_clear))) {
        lop = VK_ATTACHMENT_LOAD_OP_CLEAR;
        promoted_depth_zero_clear = true;
      }
      VkImageAspectFlags ds_load_cov = 0u;
      VkImageAspectFlags ds_store_cov = 0u;
      if (lop == VK_ATTACHMENT_LOAD_OP_CLEAR) {
        ds_load_cov |= VK_IMAGE_ASPECT_DEPTH_BIT;
        if (orig_sop == VK_ATTACHMENT_STORE_OP_STORE) {
          ds_store_cov |= VK_IMAGE_ASPECT_DEPTH_BIT;
        }
      }
      bool same_ds_stencil = has_stencil && rp.stencil.tex_handle == rp.depth.tex_handle &&
                             rp.stencil.level == rp.depth.level &&
                             rp.stencil.slice == rp.depth.slice &&
                             rp.stencil.depth_plane == rp.depth.depth_plane;
      if (same_ds_stencil) {
        VkAttachmentLoadOp slop = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
        VkAttachmentStoreOp s_orig_sop = VK_ATTACHMENT_STORE_OP_DONT_CARE;
        bool s_wants_res = false;
        (void)kido_vk_map_load_op(rp.stencil.load_action, &slop);
        (void)kido_vk_map_store_op(rp.stencil.store_action, &s_orig_sop, &s_wants_res);
        if (slop != VK_ATTACHMENT_LOAD_OP_CLEAR &&
            (depth_transient_uninit ||
             (slop == VK_ATTACHMENT_LOAD_OP_DONT_CARE && depth_pending_clear))) {
          slop = VK_ATTACHMENT_LOAD_OP_CLEAR;
          promoted_stencil_zero_clear = true;
        }
        if (slop == VK_ATTACHMENT_LOAD_OP_CLEAR) {
          ds_load_cov |= VK_IMAGE_ASPECT_STENCIL_BIT;
          if (s_orig_sop == VK_ATTACHMENT_STORE_OP_STORE) {
            ds_store_cov |= VK_IMAGE_ASPECT_STENCIL_BIT;
          }
        }
      }
      if (backing_region_covers_full_mip(
              dt->backing, amip, 0u, 0u, (dt->mtl_texture_type == 7u) ? rp.depth.depth_plane : 0u,
              rt_w, rt_h, (dt->mtl_texture_type == 7u) ? layer_count : 1u,
              alayer, layer_count, ds_load_cov)) {
        if (backing_region_covers_full_mip(
                dt->backing, amip, 0u, 0u, (dt->mtl_texture_type == 7u) ? rp.depth.depth_plane : 0u,
                rt_w, rt_h, (dt->mtl_texture_type == 7u) ? layer_count : 1u,
                alayer, layer_count, ds_store_cov)) {
          dt->backing->needs_clear_mip_mask &= ~(1u << amip);
          if (dt->backing->is_transient) dt->backing->transient_needs_init = false;
        } else if ((depth_pending_clear || depth_transient_uninit) && ds_store_cov != 0u) {
          /* Combined depth/stencil has one aspect stored and sibling DontCare: store the
           * already zero-cleared sibling too so subsequent passes never wipe stored data. */
          if ((ds_store_cov & VK_IMAGE_ASPECT_DEPTH_BIT) == 0u) {
            orig_sop = VK_ATTACHMENT_STORE_OP_STORE;
            sop = VK_ATTACHMENT_STORE_OP_STORE;
          }
          if (same_ds_stencil && (ds_store_cov & VK_IMAGE_ASPECT_STENCIL_BIT) == 0u) {
            promote_stencil_store = true;
          }
          dt->backing->needs_clear_mip_mask &= ~(1u << amip);
          if (dt->backing->is_transient) dt->backing->transient_needs_init = false;
        }
      } else if (!cmd_ensure_backing_cleared(w, cmd_buf, dt->backing, amip, 1u, slot)) {
        ctx->bad = true;
        ctx->gpu_fatal = ctx->did_intermediate_flush || w->aux_gpu_fault;
        ctx->bad_reason = "deferred clear failed for depth attachment";
        return true;
      }
      vk_barrier_image_access(w, cmd_buf, &rp_batch, dt->backing, amip, 1u,
                              VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
                              VK_PIPELINE_STAGE_2_EARLY_FRAGMENT_TESTS_BIT |
                                  VK_PIPELINE_STAGE_2_LATE_FRAGMENT_TESTS_BIT,
                              VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_READ_BIT |
                                  VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT,
                              true, ctx->cur_enc_id, false);
      pass_atts_add(pass_atts, &n_pass_atts, dt->backing, amip,
                    VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
                    VK_PIPELINE_STAGE_2_EARLY_FRAGMENT_TESTS_BIT |
                        VK_PIPELINE_STAGE_2_LATE_FRAGMENT_TESTS_BIT,
                    VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_READ_BIT |
                        VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT,
                    false, true);
      VkImageView dview = get_or_create_attachment_view(w, dt, rp.depth.level, rp.depth.slice,
                                                        rp.depth.depth_plane, layer_count,
                                                        dt->pixfmt.aspect_mask, slot);
      if (dview == VK_NULL_HANDLE) {
        ctx->bad = true;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        ctx->bad_reason = "failed creating depth attachment view";
        return true;
      }
      shared_ds_view = dview;
      depth_att.imageView = dview;
      depth_att.imageLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
      depth_att.loadOp = lop;
      depth_att.storeOp = sop;
      depth_att.clearValue.depthStencil.depth =
          promoted_depth_zero_clear ? 0.0f : (float)rp.depth.clear_depth;
      depth_att.clearValue.depthStencil.stencil =
          promoted_stencil_zero_clear ? 0u : rp.stencil.clear_stencil;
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
          ctx->bad = true;
          ctx->gpu_fatal = ctx->did_intermediate_flush || w->aux_gpu_fault;
          ctx->bad_reason = "deferred clear failed for depth resolve attachment";
          return true;
        }
        vk_barrier_image_access(w, cmd_buf, &rp_batch, rt->backing, rmip, 1u,
                                VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
                                VK_PIPELINE_STAGE_2_COLOR_ATTACHMENT_OUTPUT_BIT |
                                    VK_PIPELINE_STAGE_2_EARLY_FRAGMENT_TESTS_BIT |
                                    VK_PIPELINE_STAGE_2_LATE_FRAGMENT_TESTS_BIT,
                                VK_ACCESS_2_COLOR_ATTACHMENT_WRITE_BIT |
                                    VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT,
                                true, ctx->cur_enc_id, false);
        pass_atts_add(pass_atts, &n_pass_atts, rt->backing, rmip,
                      VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
                      VK_PIPELINE_STAGE_2_COLOR_ATTACHMENT_OUTPUT_BIT |
                          VK_PIPELINE_STAGE_2_EARLY_FRAGMENT_TESTS_BIT |
                          VK_PIPELINE_STAGE_2_LATE_FRAGMENT_TESTS_BIT,
                      VK_ACCESS_2_COLOR_ATTACHMENT_WRITE_BIT |
                          VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT,
                      true, true);
        VkImageView rview = get_or_create_attachment_view(
            w, rt, rp.depth.resolve_level, rp.depth.resolve_slice, rp.depth.resolve_depth_plane,
            layer_count, rt->pixfmt.aspect_mask, slot);
        if (rview == VK_NULL_HANDLE) {
          ctx->bad = true;
          ctx->gpu_fatal = ctx->did_intermediate_flush;
          ctx->bad_reason = "failed creating depth resolve view";
          return true;
        }
        shared_ds_res_view = rview;
        chosen_depth_resolve =
            kido_vk_map_depth_resolve_mode(rp.depth.resolve_filter, w->supported_depth_resolve_modes);
        if (rp_may_split && !rp_use_legacy_rp) {
          resolve_depth_att = depth_att;
          resolve_depth_att.loadOp = VK_ATTACHMENT_LOAD_OP_LOAD;
          resolve_depth_att.storeOp = orig_sop;
          resolve_depth_att.resolveMode = chosen_depth_resolve;
          resolve_depth_att.resolveImageView = rview;
          resolve_depth_att.resolveImageLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
          has_deferred_resolve = true;
        } else {
          depth_att.resolveMode = chosen_depth_resolve;
          depth_att.resolveImageView = rview;
          depth_att.resolveImageLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
        }
      }
    }

    if (has_stencil) {
      vk_texture_t *st = find_texture(w, rp.stencil.tex_handle, req->client_id);
      pass_sample_count = st->sample_count;
      bool same_as_depth = has_depth && rp.stencil.tex_handle == rp.depth.tex_handle &&
                           rp.stencil.level == rp.depth.level && rp.stencil.slice == rp.depth.slice &&
                           rp.stencil.depth_plane == rp.depth.depth_plane;
      if (!same_as_depth && rp_may_split && st->backing->is_transient &&
          !ensure_transient_backing_storable(w, slot, st->backing)) {
        ctx->bad = true;
        ctx->bad_status = KMTL_ERR_NOMEM;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        ctx->bad_reason = "failed materializing transient stencil attachment for split render pass";
        return true;
      }
      VkImageView sview = shared_ds_view;
      VkAttachmentLoadOp lop = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
      VkAttachmentStoreOp orig_sop = VK_ATTACHMENT_STORE_OP_DONT_CARE;
      bool wants_res = false;
      (void)kido_vk_map_load_op(rp.stencil.load_action, &lop);
      (void)kido_vk_map_store_op(rp.stencil.store_action, &orig_sop, &wants_res);
      VkAttachmentStoreOp sop = rp_may_split ? VK_ATTACHMENT_STORE_OP_STORE : orig_sop;
      if (same_as_depth) {
        if (promoted_stencil_zero_clear) {
          lop = VK_ATTACHMENT_LOAD_OP_CLEAR;
        }
        if (promote_stencil_store) {
          orig_sop = VK_ATTACHMENT_STORE_OP_STORE;
          sop = VK_ATTACHMENT_STORE_OP_STORE;
        }
      } else {
        uint32_t amip = st->base_level + rp.stencil.level;
        uint32_t alayer = (st->mtl_texture_type == 7u) ? rp.stencil.depth_plane : (st->base_slice + rp.stencil.slice);
        bool stencil_pending_clear = (st->backing->needs_clear_mip_mask & (1u << amip)) != 0u;
        bool stencil_transient_uninit = st->backing->is_transient && st->backing->transient_needs_init;
        if (lop != VK_ATTACHMENT_LOAD_OP_CLEAR &&
            (stencil_transient_uninit ||
             (lop == VK_ATTACHMENT_LOAD_OP_DONT_CARE && stencil_pending_clear))) {
          lop = VK_ATTACHMENT_LOAD_OP_CLEAR;
          promoted_stencil_zero_clear = true;
        }
        VkImageAspectFlags scov = (lop == VK_ATTACHMENT_LOAD_OP_CLEAR)
                                      ? VK_IMAGE_ASPECT_STENCIL_BIT
                                      : 0u;
        if (backing_region_covers_full_mip(
                st->backing, amip, 0u, 0u, (st->mtl_texture_type == 7u) ? rp.stencil.depth_plane : 0u,
                rt_w, rt_h, (st->mtl_texture_type == 7u) ? layer_count : 1u,
                alayer, layer_count, scov)) {
          if (sop == VK_ATTACHMENT_STORE_OP_STORE) {
            st->backing->needs_clear_mip_mask &= ~(1u << amip);
            if (st->backing->is_transient && orig_sop == VK_ATTACHMENT_STORE_OP_STORE) {
              st->backing->transient_needs_init = false;
            }
          }
        } else if (!cmd_ensure_backing_cleared(w, cmd_buf, st->backing, amip, 1u, slot)) {
          ctx->bad = true;
          ctx->gpu_fatal = ctx->did_intermediate_flush || w->aux_gpu_fault;
          ctx->bad_reason = "deferred clear failed for stencil attachment";
          return true;
        }
        vk_barrier_image_access(w, cmd_buf, &rp_batch, st->backing, amip, 1u,
                                VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
                                VK_PIPELINE_STAGE_2_EARLY_FRAGMENT_TESTS_BIT |
                                    VK_PIPELINE_STAGE_2_LATE_FRAGMENT_TESTS_BIT,
                                VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_READ_BIT |
                                    VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT,
                                true, ctx->cur_enc_id, false);
        pass_atts_add(pass_atts, &n_pass_atts, st->backing, amip,
                      VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
                      VK_PIPELINE_STAGE_2_EARLY_FRAGMENT_TESTS_BIT |
                          VK_PIPELINE_STAGE_2_LATE_FRAGMENT_TESTS_BIT,
                      VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_READ_BIT |
                          VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT,
                      false, true);
        sview = get_or_create_attachment_view(w, st, rp.stencil.level, rp.stencil.slice,
                                              rp.stencil.depth_plane, layer_count,
                                              st->pixfmt.aspect_mask, slot);
        if (sview == VK_NULL_HANDLE) {
          ctx->bad = true;
          ctx->gpu_fatal = ctx->did_intermediate_flush;
          ctx->bad_reason = "failed creating stencil attachment view";
          return true;
        }
        shared_ds_view = sview;
      }
      stencil_att.imageView = sview;
      stencil_att.imageLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
      stencil_att.loadOp = lop;
      stencil_att.storeOp = sop;
      stencil_att.clearValue.depthStencil.depth =
          promoted_depth_zero_clear ? 0.0f : (float)rp.depth.clear_depth;
      stencil_att.clearValue.depthStencil.stencil =
          promoted_stencil_zero_clear ? 0u : rp.stencil.clear_stencil;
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
            ctx->bad = true;
            ctx->gpu_fatal = ctx->did_intermediate_flush || w->aux_gpu_fault;
            ctx->bad_reason = "deferred clear failed for stencil resolve attachment";
            return true;
          }
          vk_barrier_image_access(w, cmd_buf, &rp_batch, rt->backing, rmip, 1u,
                                  VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
                                  VK_PIPELINE_STAGE_2_COLOR_ATTACHMENT_OUTPUT_BIT |
                                      VK_PIPELINE_STAGE_2_EARLY_FRAGMENT_TESTS_BIT |
                                      VK_PIPELINE_STAGE_2_LATE_FRAGMENT_TESTS_BIT,
                                  VK_ACCESS_2_COLOR_ATTACHMENT_WRITE_BIT |
                                      VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT,
                                  true, ctx->cur_enc_id, false);
          pass_atts_add(pass_atts, &n_pass_atts, rt->backing, rmip,
                        VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
                        VK_PIPELINE_STAGE_2_COLOR_ATTACHMENT_OUTPUT_BIT |
                            VK_PIPELINE_STAGE_2_EARLY_FRAGMENT_TESTS_BIT |
                            VK_PIPELINE_STAGE_2_LATE_FRAGMENT_TESTS_BIT,
                        VK_ACCESS_2_COLOR_ATTACHMENT_WRITE_BIT |
                            VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT,
                        true, true);
          rview = get_or_create_attachment_view(w, rt, rp.stencil.resolve_level, rp.stencil.resolve_slice,
                                                rp.stencil.resolve_depth_plane, layer_count,
                                                rt->pixfmt.aspect_mask, slot);
          if (rview == VK_NULL_HANDLE) {
            ctx->bad = true;
            ctx->gpu_fatal = ctx->did_intermediate_flush;
            ctx->bad_reason = "failed creating stencil resolve view";
            return true;
          }
        }
        VkResolveModeFlagBits stencil_res_mode = kido_vk_map_stencil_resolve_mode(
            rp.stencil.resolve_filter, chosen_depth_resolve,
            w->supported_stencil_resolve_modes, w->independent_ds_resolve);
        if (rp_may_split && !rp_use_legacy_rp) {
          resolve_stencil_att = stencil_att;
          resolve_stencil_att.loadOp = VK_ATTACHMENT_LOAD_OP_LOAD;
          resolve_stencil_att.storeOp = orig_sop;
          resolve_stencil_att.resolveMode = stencil_res_mode;
          resolve_stencil_att.resolveImageView = rview;
          resolve_stencil_att.resolveImageLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
          has_deferred_resolve = true;
        } else {
          stencil_att.resolveMode = stencil_res_mode;
          stencil_att.resolveImageView = rview;
          stencil_att.resolveImageLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
        }
      }
    }

    vk_barrier_batch_flush(w, cmd_buf, &rp_batch);

    if (rp_use_legacy_rp) {
      if (has_depth || has_stencil) {
        legacy_clears[legacy_fb_count].depthStencil.depth =
            promoted_depth_zero_clear ? 0.0f : (float)rp.depth.clear_depth;
        legacy_clears[legacy_fb_count].depthStencil.stencil =
            promoted_stencil_zero_clear ? 0u : rp.stencil.clear_stencil;
        legacy_fb_views[legacy_fb_count++] = shared_ds_view;
      }
      if (!begin_fbfetch_legacy_render_pass(
              w, slot, cmd_buf, eff_color_count, legacy_color_fmts, legacy_color_loads,
              legacy_color_stores, legacy_depth_fmt, legacy_depth_load, legacy_depth_store,
              legacy_stencil_fmt, legacy_stencil_load, legacy_stencil_store, pass_sample_count,
              legacy_fb_count, legacy_fb_views, legacy_clears, rt_w, rt_h, layer_count,
              &ctx->bad_reason)) {
        ctx->bad = true;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        return true;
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
    render_enc_reset(rs, rt_w, rt_h, eff_color_count, has_depth, has_stencil);
    rs->layer_count = layer_count;
    rs->using_legacy_rp = rp_use_legacy_rp;
    rs->rp_uses_fbfetch = rp_uses_fbfetch;
    rs->color_att_layout = color_att_layout;
    rs->n_pass_atts = n_pass_atts;
    for (uint32_t a = 0u; a < n_pass_atts; a++) {
      rs->pass_atts[a] = pass_atts[a];
    }
    rs->has_deferred_resolve = has_deferred_resolve;
    rs->resolve_depth_att = resolve_depth_att;
    rs->resolve_stencil_att = resolve_stencil_att;
    kido_vk_alias_pass_init(&rs->alias_state, rp_may_split);
    rs->n_att_refs = (n_att_bks < KIDO_VK_ALIAS_MAX_ATTS) ? n_att_bks : KIDO_VK_ALIAS_MAX_ATTS;
    for (uint32_t a = 0u; a < rs->n_att_refs; a++) {
      rs->att_refs[a] = (kido_vk_att_ref_t){.backing = att_bks[a], .mip = att_mips[a]};
    }
    for (uint32_t i = 0u; i < eff_color_count; i++) {
      rs->color_att_views[i] = pass_color_views[i];
      rs->color_att_layouts[i] = pass_color_layouts[i];
      rs->reopen_color_atts[i] = color_atts[i];
      if (rs->reopen_color_atts[i].imageView != VK_NULL_HANDLE) {
        rs->reopen_color_atts[i].loadOp = VK_ATTACHMENT_LOAD_OP_LOAD;
        rs->reopen_color_atts[i].storeOp = VK_ATTACHMENT_STORE_OP_STORE;
      }
      rs->resolve_color_atts[i] = resolve_color_atts[i];
      rs->legacy_color_fmts[i] = legacy_color_fmts[i];
    }
    if (has_depth) {
      rs->reopen_depth_att = depth_att;
      rs->reopen_depth_att.loadOp = VK_ATTACHMENT_LOAD_OP_LOAD;
      rs->reopen_depth_att.storeOp = VK_ATTACHMENT_STORE_OP_STORE;
    }
    if (has_stencil) {
      rs->reopen_stencil_att = stencil_att;
      rs->reopen_stencil_att.loadOp = VK_ATTACHMENT_LOAD_OP_LOAD;
      rs->reopen_stencil_att.storeOp = VK_ATTACHMENT_STORE_OP_STORE;
    }
    rs->legacy_depth_fmt = legacy_depth_fmt;
    rs->legacy_stencil_fmt = legacy_stencil_fmt;
    rs->legacy_sample_count = pass_sample_count;
    rs->legacy_fb_count = legacy_fb_count;
    for (uint32_t i = 0u; i < legacy_fb_count && i < KMTL_MAX_COLOR_ATTACHMENTS + 1u; i++) {
      rs->legacy_fb_views[i] = legacy_fb_views[i];
    }
    ctx->any_gpu_cmd = true;
    return true;
  }

  case KMTL_CMD_SET_RENDER_PIPELINE: {
    struct kmtl_cmd_set_state c;
    memcpy(&c, rec, sizeof(c));
    ptrdiff_t nidx = find_render_pipeline_idx(w, c.state_handle, req->client_id);
    if (nidx != rs->cur_rpso_idx) {
      rs->cur_rpso_idx = nidx;
      rs->dirty_mask |= KMTL_DIRTY_PIPELINE | KMTL_DIRTY_VTX_BUFS | KMTL_DIRTY_VTX_DESC |
                        KMTL_DIRTY_FRAG_DESC | KMTL_DIRTY_PUSH_CONST;
    }
    return true;
  }

  case KMTL_CMD_SET_VIEWPORT: {
    struct kmtl_cmd_set_viewport c;
    memcpy(&c, rec, sizeof(c));
    rs->num_viewports = 1u;
    rs->viewports[0] = c.vp;
    rs->dirty_mask |= KMTL_DIRTY_VIEWPORT;
    return true;
  }

  case KMTL_CMD_SET_VIEWPORTS: {
    struct kmtl_cmd_set_viewports c;
    memcpy(&c, rec, sizeof(c));
    rs->num_viewports = c.count;
    memcpy(rs->viewports, rec + sizeof(c), (size_t)c.count * sizeof(struct kmtl_viewport_data));
    rs->dirty_mask |= KMTL_DIRTY_VIEWPORT;
    return true;
  }

  case KMTL_CMD_SET_SCISSOR_RECT: {
    struct kmtl_cmd_set_scissor c;
    memcpy(&c, rec, sizeof(c));
    rs->num_scissors = 1u;
    rs->scissors[0] = c.rect;
    rs->dirty_mask |= KMTL_DIRTY_SCISSOR;
    return true;
  }

  case KMTL_CMD_SET_SCISSOR_RECTS: {
    struct kmtl_cmd_set_scissors c;
    memcpy(&c, rec, sizeof(c));
    rs->num_scissors = c.count;
    memcpy(rs->scissors, rec + sizeof(c), (size_t)c.count * sizeof(struct kmtl_scissor_data));
    rs->dirty_mask |= KMTL_DIRTY_SCISSOR;
    return true;
  }

  case KMTL_CMD_SET_CULL_MODE: {
    struct kmtl_cmd_set_u32 c;
    memcpy(&c, rec, sizeof(c));
    if (rs->cull_mode != c.value) {
      rs->cull_mode = c.value;
      rs->dirty_mask |= KMTL_DIRTY_CULL;
    }
    return true;
  }

  case KMTL_CMD_SET_FRONT_FACING_WINDING: {
    struct kmtl_cmd_set_u32 c;
    memcpy(&c, rec, sizeof(c));
    if (rs->front_winding != c.value) {
      rs->front_winding = c.value;
      rs->dirty_mask |= KMTL_DIRTY_FRONT_FACE;
    }
    return true;
  }

  case KMTL_CMD_SET_TRIANGLE_FILL_MODE: {
    struct kmtl_cmd_set_u32 c;
    memcpy(&c, rec, sizeof(c));
    if (rs->fill_mode != c.value) {
      rs->fill_mode = c.value;
      rs->dirty_mask |= KMTL_DIRTY_PIPELINE;
    }
    return true;
  }

  case KMTL_CMD_SET_DEPTH_STENCIL_STATE: {
    struct kmtl_cmd_set_state c;
    memcpy(&c, rec, sizeof(c));
    if (c.state_handle == 0) {
      render_enc_set_default_ds(&rs->ds);
    } else {
      vk_depth_stencil_t *d = find_depth_stencil(w, c.state_handle, req->client_id);
      if (d) rs->ds = *d;
    }
    rs->dirty_mask |= KMTL_DIRTY_DEPTH_STENCIL;
    return true;
  }

  case KMTL_CMD_SET_DEPTH_BIAS: {
    struct kmtl_cmd_set_depth_bias c;
    memcpy(&c, rec, sizeof(c));
    rs->depth_bias = c.depth_bias;
    rs->depth_bias_slope = c.slope_scale;
    rs->depth_bias_clamp = c.clamp;
    rs->dirty_mask |= KMTL_DIRTY_DEPTH_BIAS;
    return true;
  }

  case KMTL_CMD_SET_DEPTH_CLIP_MODE: {
    struct kmtl_cmd_set_u32 c;
    memcpy(&c, rec, sizeof(c));
    if (rs->depth_clip_mode != c.value) {
      rs->depth_clip_mode = c.value;
      rs->dirty_mask |= KMTL_DIRTY_PIPELINE;
    }
    return true;
  }

  case KMTL_CMD_SET_STENCIL_REF: {
    struct kmtl_cmd_set_u32 c;
    memcpy(&c, rec, sizeof(c));
    uint32_t nf = c.value;
    uint32_t nb = (hdr->flags & 1u) ? c.aux : c.value;
    if (rs->stencil_ref_front != nf || rs->stencil_ref_back != nb) {
      rs->stencil_ref_front = nf;
      rs->stencil_ref_back = nb;
      rs->dirty_mask |= KMTL_DIRTY_STENCIL_REF;
    }
    return true;
  }

  case KMTL_CMD_SET_BLEND_COLOR: {
    struct kmtl_cmd_set_blend_color c;
    memcpy(&c, rec, sizeof(c));
    rs->blend_color[0] = c.r;
    rs->blend_color[1] = c.g;
    rs->blend_color[2] = c.b;
    rs->blend_color[3] = c.a;
    rs->dirty_mask |= KMTL_DIRTY_BLEND_COLOR;
    return true;
  }

  case KMTL_CMD_SET_VISIBILITY_RESULT_MODE: {
    struct kmtl_cmd_set_visibility_mode c;
    memcpy(&c, rec, sizeof(c));
    if (rs->occ_active && slot->occ_query_pool) {
      vkCmdEndQuery(cmd_buf, slot->occ_query_pool, rs->occ_cur_query);
      rs->occ_active = false;
    }
    if (c.mode != KMTL_VISIBILITY_MODE_DISABLED && slot->occ_query_pool &&
        rs->occ_next_query < KMTL_OCC_QUERY_CAP && rs->occ_rec_count < KMTL_OCC_QUERY_CAP) {
      ptrdiff_t bidx = find_buffer_idx(w, c.buf_handle, req->client_id);
      if (bidx >= 0) {
        uint32_t qidx = rs->occ_next_query++;
        VkQueryControlFlags qflags =
            (c.mode == KMTL_VISIBILITY_MODE_COUNTING && w->has_occlusion_query_precise)
                ? VK_QUERY_CONTROL_PRECISE_BIT
                : 0u;
        vkCmdBeginQuery(cmd_buf, slot->occ_query_pool, qidx, qflags);
        rs->occ_active = true;
        rs->occ_cur_query = qidx;
        rs->occ_cur_mode = c.mode;
        rs->occ_cur_buf = bidx;
        rs->occ_cur_off = c.offset;
        rs->occ_cur_qflags = qflags;
        rs->occ_rec_qidx[rs->occ_rec_count] = qidx;
        rs->occ_rec_buf[rs->occ_rec_count] = bidx;
        rs->occ_rec_off[rs->occ_rec_count] = c.offset;
        rs->occ_rec_mode[rs->occ_rec_count] = c.mode;
        rs->occ_rec_is_cont[rs->occ_rec_count] = false;
        rs->occ_rec_count++;
        ctx->any_gpu_cmd = true;
      }
    }
    return true;
  }

  case KMTL_CMD_SET_VERTEX_BUFFER:
  case KMTL_CMD_SET_FRAGMENT_BUFFER: {
    uint32_t st = (hdr->op == KMTL_CMD_SET_FRAGMENT_BUFFER) ? 1u : 0u;
    struct kmtl_cmd_set_buffer c;
    memcpy(&c, rec, sizeof(c));
    uint32_t bit = (1u << c.index);
    ptrdiff_t nidx = (c.buf_handle == 0) ? -1 : find_buffer_idx(w, c.buf_handle, req->client_id);
    uint64_t noff = (c.buf_handle == 0) ? 0ULL : c.offset;
    bool changed = rs->is_bytes[st][c.index] || rs->buf_idx[st][c.index] != nidx ||
                   rs->buf_off[st][c.index] != noff;
    rs->is_bytes[st][c.index] = false;
    rs->bytes_src[st][c.index] = NULL;
    rs->bytes_off[st][c.index] = 0ULL;
    rs->bytes_len[st][c.index] = 0u;
    rs->bytes_unstaged_mask[st] &= ~bit;
    rs->bytes_written_mask[st] &= ~bit;
    rs->bytes_cached_mask[st] &= ~bit;
    rs->bytes_ro_mask[st] &= ~bit;
    rs->buf_idx[st][c.index] = nidx;
    rs->buf_off[st][c.index] = noff;
    if (changed) {
      rs->dirty_buf_mask[st] |= bit;
      rs->dirty_mask |= (st == 0u) ? (KMTL_DIRTY_VTX_BUFS | KMTL_DIRTY_VTX_DESC | KMTL_DIRTY_PUSH_CONST)
                                   : KMTL_DIRTY_FRAG_DESC;
    }
    return true;
  }

  case KMTL_CMD_SET_VERTEX_BUFFER_OFFSET:
  case KMTL_CMD_SET_FRAGMENT_BUFFER_OFFSET: {
    uint32_t st = (hdr->op == KMTL_CMD_SET_FRAGMENT_BUFFER_OFFSET) ? 1u : 0u;
    struct kmtl_cmd_set_buffer_offset c;
    memcpy(&c, rec, sizeof(c));
    if (rs->buf_off[st][c.index] != c.offset) {
      rs->buf_off[st][c.index] = c.offset;
      rs->dirty_buf_mask[st] |= (1u << c.index);
      rs->dirty_mask |= (st == 0u) ? (KMTL_DIRTY_VTX_BUFS | KMTL_DIRTY_VTX_DESC | KMTL_DIRTY_PUSH_CONST)
                                   : KMTL_DIRTY_FRAG_DESC;
    }
    return true;
  }

  case KMTL_CMD_SET_VERTEX_BYTES:
  case KMTL_CMD_SET_FRAGMENT_BYTES: {
    uint32_t st = (hdr->op == KMTL_CMD_SET_FRAGMENT_BYTES) ? 1u : 0u;
    struct kmtl_cmd_set_bytes c;
    memcpy(&c, rec, sizeof(c));
    const uint8_t *src = rec + sizeof(c);
    uint32_t bit = (1u << c.index);
    if (rs->is_bytes[st][c.index] &&
        rs->bytes_len[st][c.index] == c.length &&
        rs->bytes_src[st][c.index] != NULL &&
        (rs->bytes_written_mask[st] & bit) == 0u &&
        (c.length == 0u || memcmp(rs->bytes_src[st][c.index], src, c.length) == 0)) {
      return true;
    }
    rs->buf_idx[st][c.index] = -1;
    rs->is_bytes[st][c.index] = true;
    rs->bytes_src[st][c.index] = src;
    rs->bytes_off[st][c.index] = 0ULL;
    rs->bytes_len[st][c.index] = c.length;
    rs->bytes_unstaged_mask[st] |= bit;
    rs->bytes_written_mask[st] &= ~bit;
    rs->bytes_cached_mask[st] &= ~bit;
    rs->bytes_ro_mask[st] &= ~bit;
    rs->dirty_buf_mask[st] |= bit;
    rs->dirty_mask |= (st == 0u) ? (KMTL_DIRTY_VTX_BUFS | KMTL_DIRTY_VTX_DESC | KMTL_DIRTY_PUSH_CONST)
                                 : KMTL_DIRTY_FRAG_DESC;
    return true;
  }

  case KMTL_CMD_SET_VERTEX_TEXTURE:
  case KMTL_CMD_SET_FRAGMENT_TEXTURE: {
    uint32_t st = (hdr->op == KMTL_CMD_SET_FRAGMENT_TEXTURE) ? 1u : 0u;
    struct kmtl_cmd_set_texture c;
    memcpy(&c, rec, sizeof(c));
    if (c.index < KMTL_VK_MAX_GFX_TEXTURES) {
      ptrdiff_t nidx = c.tex_handle ? find_texture_idx(w, c.tex_handle, req->client_id) : -1;
      if (rs->tex_idx[st][c.index] != nidx) {
        rs->tex_idx[st][c.index] = nidx;
        rs->dirty_tex_mask[st] |= (1u << c.index);
        rs->dirty_mask |= (st == 0u) ? KMTL_DIRTY_VTX_DESC : KMTL_DIRTY_FRAG_DESC;
      }
    }
    return true;
  }

  case KMTL_CMD_SET_VERTEX_SAMPLER:
  case KMTL_CMD_SET_FRAGMENT_SAMPLER: {
    uint32_t st = (hdr->op == KMTL_CMD_SET_FRAGMENT_SAMPLER) ? 1u : 0u;
    struct kmtl_cmd_set_sampler c;
    memcpy(&c, rec, sizeof(c));
    if (c.index < KMTL_VK_MAX_GFX_SAMPLERS) {
      ptrdiff_t nidx = c.sampler_handle ? find_sampler_idx(w, c.sampler_handle, req->client_id) : -1;
      if (rs->samp_idx[st][c.index] != nidx) {
        rs->samp_idx[st][c.index] = nidx;
        rs->dirty_samp_mask[st] |= (1u << c.index);
        rs->dirty_mask |= (st == 0u) ? KMTL_DIRTY_VTX_DESC : KMTL_DIRTY_FRAG_DESC;
      }
    }
    return true;
  }

  case KMTL_CMD_DRAW_PRIMITIVES: {
    struct kmtl_cmd_draw_primitives c;
    memcpy(&c, rec, sizeof(c));
    const char *derr = NULL;
    if (!vk_render_resolve_aliased_textures(ctx, &derr) ||
        !prepare_draw_call(w, slot, rs, &ctx->sb_cache, req->client_id, &ctx->ro_const_buf,
                           &ctx->staging_cursor, c.primitive_type, &derr)) {
      ctx->bad = true;
      ctx->gpu_fatal = ctx->did_intermediate_flush;
      ctx->bad_reason = derr ? derr : "drawPrimitives failed";
      return true;
    }
    if (c.vertex_count > 0) {
      vkCmdDraw(cmd_buf, (uint32_t)c.vertex_count, (uint32_t)c.instance_count,
                (uint32_t)c.vertex_start, (uint32_t)c.base_instance);
    }
    ctx->any_gpu_cmd = true;
    return true;
  }

  case KMTL_CMD_DRAW_INDEXED_PRIMITIVES: {
    struct kmtl_cmd_draw_indexed c;
    memcpy(&c, rec, sizeof(c));
    const char *derr = NULL;
    if (!vk_render_resolve_aliased_textures(ctx, &derr) ||
        !prepare_draw_call(w, slot, rs, &ctx->sb_cache, req->client_id, &ctx->ro_const_buf,
                           &ctx->staging_cursor, c.primitive_type, &derr)) {
      ctx->bad = true;
      ctx->gpu_fatal = ctx->did_intermediate_flush;
      ctx->bad_reason = derr ? derr : "drawIndexedPrimitives failed";
      return true;
    }
    ptrdiff_t ibidx = find_buffer_idx(w, c.index_buf_handle, req->client_id);
    VkBuffer ibuf = w->buffers[ibidx].buffer;
    VkIndexType itype = (c.index_type == 0u) ? VK_INDEX_TYPE_UINT16 : VK_INDEX_TYPE_UINT32;
    if (rs->bound_idx_buf != ibuf || rs->bound_idx_off != c.index_buf_offset ||
        rs->bound_idx_type != itype) {
      vkCmdBindIndexBuffer(cmd_buf, ibuf, c.index_buf_offset, itype);
      rs->bound_idx_buf = ibuf;
      rs->bound_idx_off = c.index_buf_offset;
      rs->bound_idx_type = itype;
    }
    if (c.index_count > 0) {
      vkCmdDrawIndexed(cmd_buf, (uint32_t)c.index_count, (uint32_t)c.instance_count, 0u,
                       (int32_t)c.base_vertex, (uint32_t)c.base_instance);
    }
    ctx->any_gpu_cmd = true;
    return true;
  }

  case KMTL_CMD_DRAW_PRIMITIVES_INDIRECT: {
    struct kmtl_cmd_draw_indirect c;
    memcpy(&c, rec, sizeof(c));
    const char *derr = NULL;
    if (!vk_render_resolve_aliased_textures(ctx, &derr) ||
        !prepare_draw_call(w, slot, rs, &ctx->sb_cache, req->client_id, &ctx->ro_const_buf,
                           &ctx->staging_cursor, c.primitive_type, &derr)) {
      ctx->bad = true;
      ctx->gpu_fatal = ctx->did_intermediate_flush;
      ctx->bad_reason = derr ? derr : "drawPrimitives indirect failed";
      return true;
    }
    ptrdiff_t ibidx = find_buffer_idx(w, c.buf_handle, req->client_id);
    vkCmdDrawIndirect(cmd_buf, w->buffers[ibidx].buffer, c.buf_offset, 1u, 16u);
    ctx->chunk_dispatches++;
    if (KMTL_INDIRECT_WG_ESTIMATE <= UINT64_MAX - ctx->chunk_workgroups) {
      ctx->chunk_workgroups += KMTL_INDIRECT_WG_ESTIMATE;
    } else {
      ctx->chunk_workgroups = UINT64_MAX;
    }
    ctx->any_gpu_cmd = true;
    return true;
  }

  case KMTL_CMD_DRAW_INDEXED_PRIMITIVES_INDIRECT: {
    struct kmtl_cmd_draw_indexed_indirect c;
    memcpy(&c, rec, sizeof(c));
    const char *derr = NULL;
    if (!vk_render_resolve_aliased_textures(ctx, &derr) ||
        !prepare_draw_call(w, slot, rs, &ctx->sb_cache, req->client_id, &ctx->ro_const_buf,
                           &ctx->staging_cursor, c.primitive_type, &derr)) {
      ctx->bad = true;
      ctx->gpu_fatal = ctx->did_intermediate_flush;
      ctx->bad_reason = derr ? derr : "drawIndexedPrimitives indirect failed";
      return true;
    }
    ptrdiff_t idx_b = find_buffer_idx(w, c.index_buf_handle, req->client_id);
    ptrdiff_t ind_b = find_buffer_idx(w, c.indirect_buf_handle, req->client_id);
    VkBuffer ibuf = w->buffers[idx_b].buffer;
    VkIndexType itype = (c.index_type == 0u) ? VK_INDEX_TYPE_UINT16 : VK_INDEX_TYPE_UINT32;
    if (rs->bound_idx_buf != ibuf || rs->bound_idx_off != c.index_buf_offset ||
        rs->bound_idx_type != itype) {
      vkCmdBindIndexBuffer(cmd_buf, ibuf, c.index_buf_offset, itype);
      rs->bound_idx_buf = ibuf;
      rs->bound_idx_off = c.index_buf_offset;
      rs->bound_idx_type = itype;
    }
    vkCmdDrawIndexedIndirect(cmd_buf, w->buffers[ind_b].buffer, c.indirect_buf_offset, 1u, 20u);
    ctx->chunk_dispatches++;
    if (KMTL_INDIRECT_WG_ESTIMATE <= UINT64_MAX - ctx->chunk_workgroups) {
      ctx->chunk_workgroups += KMTL_INDIRECT_WG_ESTIMATE;
    } else {
      ctx->chunk_workgroups = UINT64_MAX;
    }
    ctx->any_gpu_cmd = true;
    return true;
  }

  default:
    return false;
  }
}
