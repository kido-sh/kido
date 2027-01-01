/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_worker_internal.h"
#ifdef __linux__
#include <linux/sync_file.h>
#endif

bool slot_ensure_staging(worker_t *w, vk_cmd_slot_t *s) {
  if (s->staging_ptr) return true;
  if (!vram_budget_allows(w, w->slot_staging_bytes)) return false;
  if (!alloc_staging_vk_buffer(w, w->slot_staging_bytes, &s->staging_buf, &s->staging_mem, &s->staging_ptr)) {
    return false;
  }
  s->staging_hwm = 0ULL;
  w->staging_vram_bytes += w->slot_staging_bytes;
  return true;
}

static bool create_vk_desc_pool(worker_t *w, VkDescriptorPool *out_pool) {
  VkDescriptorPoolSize pool_szs[8] = {
      {.type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .descriptorCount = VK_POOL_SSBO_CAP},
      {.type = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, .descriptorCount = VK_POOL_UBO_CAP},
      {.type = VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE, .descriptorCount = VK_POOL_TEX_CAP},
      {.type = VK_DESCRIPTOR_TYPE_STORAGE_IMAGE, .descriptorCount = VK_POOL_IMG_CAP},
      {.type = VK_DESCRIPTOR_TYPE_SAMPLER, .descriptorCount = VK_POOL_SAMP_CAP},
      {.type = VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, .descriptorCount = VK_POOL_COMB_CAP},
      {.type = VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT, .descriptorCount = 1024u},
      {.type = VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR, .descriptorCount = 512u},
  };
  VkDescriptorPoolCreateInfo dpci = {
      .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
      .maxSets = VK_POOL_MAX_SETS,
      .poolSizeCount = w->has_raytracing ? 8u : 7u,
      .pPoolSizes = pool_szs,
  };
  return vkCreateDescriptorPool(w->device, &dpci, NULL, out_pool) == VK_SUCCESS;
}

static bool slot_append_desc_pool(worker_t *w, vk_cmd_slot_t *s) {
  if (s->n_desc_pools == s->cap_desc_pools) {
    if (s->cap_desc_pools > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_desc_pools ? s->cap_desc_pools * 2u : 4u;
    if (ncap > SIZE_MAX / sizeof(*s->desc_pools)) return false;
    vk_desc_pool_chunk_t *np = realloc(s->desc_pools, ncap * sizeof(*np));
    if (!np) return false;
    s->desc_pools = np;
    s->cap_desc_pools = ncap;
  }
  VkDescriptorPool pool = VK_NULL_HANDLE;
  if (!create_vk_desc_pool(w, &pool)) return false;
  s->desc_pools[s->n_desc_pools++] = (vk_desc_pool_chunk_t){.pool = pool, .sets_used = 0u};
  return true;
}

void slot_reset_desc_pools(worker_t *w, vk_cmd_slot_t *s) {
  for (size_t i = 0; i < s->n_desc_pools; i++) {
    if (s->desc_pools[i].sets_used > 0u && s->desc_pools[i].pool) {
      vkResetDescriptorPool(w->device, s->desc_pools[i].pool, 0);
      s->desc_pools[i].sets_used = 0u;
    }
  }
  s->cur_desc_pool = 0;
}

static void slot_trim_desc_pools(worker_t *w, vk_cmd_slot_t *s) {
  if (s->n_desc_pools > 1u) {
    for (size_t i = 1u; i < s->n_desc_pools; i++) {
      if (s->desc_pools[i].pool) vkDestroyDescriptorPool(w->device, s->desc_pools[i].pool, NULL);
    }
    s->n_desc_pools = 1u;
  }
  if (s->n_desc_pools > 0 && s->desc_pools[0].pool) {
    vkResetDescriptorPool(w->device, s->desc_pools[0].pool, 0);
    s->desc_pools[0].sets_used = 0u;
  }
  s->cur_desc_pool = 0;
}

bool slot_alloc_desc_set(worker_t *w,
                                vk_cmd_slot_t *s,
                                VkDescriptorSetLayout ds_layout,
                                VkDescriptorSet *out_set) {
  if (s->n_desc_pools == 0) {
    if (!slot_append_desc_pool(w, s)) return false;
    s->cur_desc_pool = 0;
  }
  bool created_fresh = false;
  for (;;) {
    vk_desc_pool_chunk_t *cur = &s->desc_pools[s->cur_desc_pool];
    if (cur->sets_used < VK_POOL_MAX_SETS) {
      VkDescriptorSetAllocateInfo dsai = {
          .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
          .descriptorPool = cur->pool,
          .descriptorSetCount = 1,
          .pSetLayouts = &ds_layout,
      };
      VkResult vr = vkAllocateDescriptorSets(w->device, &dsai, out_set);
      if (vr == VK_SUCCESS) {
        cur->sets_used++;
        return true;
      }
      if (vr != VK_ERROR_OUT_OF_POOL_MEMORY && vr != VK_ERROR_FRAGMENTED_POOL) {
        return false;
      }
    }
    if (s->cur_desc_pool + 1u < s->n_desc_pools) {
      s->cur_desc_pool++;
      continue;
    }
    if (created_fresh) return false;
    if (!slot_append_desc_pool(w, s)) return false;
    s->cur_desc_pool = s->n_desc_pools - 1u;
    created_fresh = true;
  }
}

bool slot_push_touched_buf(vk_cmd_slot_t *s, size_t bidx, bool written, size_t *out_pos) {
  if (s->n_touched == s->cap_touched) {
    if (s->cap_touched > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_touched ? s->cap_touched * 2u : 32u;
    if (ncap > SIZE_MAX / sizeof(*s->touched_idx)) return false;
    size_t *nidx = realloc(s->touched_idx, ncap * sizeof(*nidx));
    if (!nidx) return false;
    s->touched_idx = nidx;
    bool *nwr = realloc(s->touched_written, ncap * sizeof(*nwr));
    if (!nwr) return false;
    s->touched_written = nwr;
    s->cap_touched = ncap;
  }
  size_t pos = s->n_touched++;
  s->touched_idx[pos] = bidx;
  s->touched_written[pos] = written;
  if (out_pos) *out_pos = pos;
  return true;
}

bool slot_push_size(size_t **arr, size_t *len, size_t *cap, size_t val) {
  if (*len == *cap) {
    if (*cap > SIZE_MAX / 2u) return false;
    size_t ncap = *cap ? *cap * 2u : 32u;
    if (ncap > SIZE_MAX / sizeof(**arr)) return false;
    size_t *na = realloc(*arr, ncap * sizeof(*na));
    if (!na) return false;
    *arr = na;
    *cap = ncap;
  }
  (*arr)[(*len)++] = val;
  return true;
}

bool slot_push_deferred_pipe(vk_cmd_slot_t *s, VkPipeline pipe) {
  if (s->n_deferred_pipes == s->cap_deferred_pipes) {
    if (s->cap_deferred_pipes > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_deferred_pipes ? s->cap_deferred_pipes * 2u : 16u;
    if (ncap > SIZE_MAX / sizeof(*s->deferred_pipes)) return false;
    VkPipeline *np = realloc(s->deferred_pipes, ncap * sizeof(*np));
    if (!np) return false;
    s->deferred_pipes = np;
    s->cap_deferred_pipes = ncap;
  }
  s->deferred_pipes[s->n_deferred_pipes++] = pipe;
  return true;
}

bool slot_push_deferred_shader(vk_cmd_slot_t *s, VkShaderModule shader) {
  if (s->n_deferred_shaders == s->cap_deferred_shaders) {
    if (s->cap_deferred_shaders > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_deferred_shaders ? s->cap_deferred_shaders * 2u : 16u;
    if (ncap > SIZE_MAX / sizeof(*s->deferred_shaders)) return false;
    VkShaderModule *ns = realloc(s->deferred_shaders, ncap * sizeof(*ns));
    if (!ns) return false;
    s->deferred_shaders = ns;
    s->cap_deferred_shaders = ncap;
  }
  s->deferred_shaders[s->n_deferred_shaders++] = shader;
  return true;
}

bool slot_push_deferred_view(vk_cmd_slot_t *s, VkImageView view) {
  if (s->n_deferred_views == s->cap_deferred_views) {
    if (s->cap_deferred_views > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_deferred_views ? s->cap_deferred_views * 2u : 16u;
    if (ncap > SIZE_MAX / sizeof(*s->deferred_views)) return false;
    VkImageView *nv = realloc(s->deferred_views, ncap * sizeof(*nv));
    if (!nv) return false;
    s->deferred_views = nv;
    s->cap_deferred_views = ncap;
  }
  s->deferred_views[s->n_deferred_views++] = view;
  return true;
}

bool slot_push_deferred_rp(vk_cmd_slot_t *s, VkRenderPass rp) {
  if (s->n_deferred_rps == s->cap_deferred_rps) {
    if (s->cap_deferred_rps > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_deferred_rps ? s->cap_deferred_rps * 2u : 8u;
    if (ncap > SIZE_MAX / sizeof(*s->deferred_rps)) return false;
    VkRenderPass *nr = realloc(s->deferred_rps, ncap * sizeof(*nr));
    if (!nr) return false;
    s->deferred_rps = nr;
    s->cap_deferred_rps = ncap;
  }
  s->deferred_rps[s->n_deferred_rps++] = rp;
  return true;
}

bool slot_push_deferred_fb(vk_cmd_slot_t *s, VkFramebuffer fb) {
  if (s->n_deferred_fbs == s->cap_deferred_fbs) {
    if (s->cap_deferred_fbs > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_deferred_fbs ? s->cap_deferred_fbs * 2u : 8u;
    if (ncap > SIZE_MAX / sizeof(*s->deferred_fbs)) return false;
    VkFramebuffer *nf = realloc(s->deferred_fbs, ncap * sizeof(*nf));
    if (!nf) return false;
    s->deferred_fbs = nf;
    s->cap_deferred_fbs = ncap;
  }
  s->deferred_fbs[s->n_deferred_fbs++] = fb;
  return true;
}

bool slot_push_deferred_img(vk_cmd_slot_t *s, VkImage image, VkDeviceMemory memory, uint64_t alloc_bytes) {
  if (s->n_deferred_imgs == s->cap_deferred_imgs) {
    if (s->cap_deferred_imgs > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_deferred_imgs ? s->cap_deferred_imgs * 2u : 8u;
    if (ncap > SIZE_MAX / sizeof(*s->deferred_imgs)) return false;
    vk_deferred_img_t *ni = realloc(s->deferred_imgs, ncap * sizeof(*ni));
    if (!ni) return false;
    s->deferred_imgs = ni;
    s->cap_deferred_imgs = ncap;
  }
  s->deferred_imgs[s->n_deferred_imgs++] = (vk_deferred_img_t){
      .image = image,
      .memory = memory,
      .alloc_bytes = alloc_bytes,
  };
  return true;
}

bool slot_push_deferred_buf(vk_cmd_slot_t *s, VkBuffer buffer, VkDeviceMemory memory) {
  if (buffer == VK_NULL_HANDLE && memory == VK_NULL_HANDLE) return true;
  if (s->n_deferred_bufs == s->cap_deferred_bufs) {
    if (s->cap_deferred_bufs > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_deferred_bufs ? s->cap_deferred_bufs * 2u : 8u;
    if (ncap > SIZE_MAX / sizeof(*s->deferred_bufs)) return false;
    vk_deferred_buf_t *nb = realloc(s->deferred_bufs, ncap * sizeof(*nb));
    if (!nb) return false;
    s->deferred_bufs = nb;
    s->cap_deferred_bufs = ncap;
  }
  s->deferred_bufs[s->n_deferred_bufs++] = (vk_deferred_buf_t){
      .buffer = buffer,
      .memory = memory,
  };
  return true;
}

bool slot_push_deferred_as(vk_cmd_slot_t *s, VkAccelerationStructureKHR vk_as) {
  if (vk_as == VK_NULL_HANDLE) return true;
  if (s->n_deferred_as == s->cap_deferred_as) {
    if (s->cap_deferred_as > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_deferred_as ? s->cap_deferred_as * 2u : 8u;
    if (ncap > SIZE_MAX / sizeof(*s->deferred_as)) return false;
    VkAccelerationStructureKHR *na = realloc(s->deferred_as, ncap * sizeof(*na));
    if (!na) return false;
    s->deferred_as = na;
    s->cap_deferred_as = ncap;
  }
  s->deferred_as[s->n_deferred_as++] = vk_as;
  return true;
}

static void slot_drop_deferred_blas_cb(size_t bidx, void *ctx) {
  worker_t *w = (worker_t *)ctx;
  if (!w || bidx >= w->accel_structs_cap) return;
  vk_accel_struct_t *blas = &w->accel_structs[bidx];
  if (blas->tlas_refs > 0u) blas->tlas_refs--;
  if (blas->active && blas->inflight_refs == 0u && blas->tlas_refs == 0u &&
      blas->pending_destroy) {
    destroy_accel_struct_slot_now(w, blas);
  }
}

static void slot_rollback_tlas_blas_cb(size_t tlas_idx,
                                       size_t *restore_blas_idx,
                                       uint32_t restore_blas_cnt,
                                       void *ctx) {
  worker_t *w = (worker_t *)ctx;
  if (w && tlas_idx < w->accel_structs_cap && w->accel_structs[tlas_idx].active) {
    vk_accel_struct_t *tlas = &w->accel_structs[tlas_idx];
    release_tlas_blas_refs(w, tlas);
    tlas->tlas_blas_idx = restore_blas_idx;
    tlas->tlas_blas_cnt = restore_blas_cnt;
  } else {
    free(restore_blas_idx);
  }
}

bool slot_push_tlas_blas_undo(vk_cmd_slot_t *s,
                              size_t tlas_idx,
                              size_t *old_blas_idx,
                              uint32_t old_blas_cnt) {
  if (!s) return false;
  return kido_vk_tlas_journal_push(&s->tlas_ref_journal, tlas_idx, old_blas_idx, old_blas_cnt);
}

void slot_release_deferred_tlas_blas_refs(worker_t *w, vk_cmd_slot_t *s) {
  if (!s) return;
  kido_vk_tlas_journal_commit_retire(&s->tlas_ref_journal, w ? slot_drop_deferred_blas_cb : NULL,
                                     w);
}

void slot_restore_tlas_blas_refs(worker_t *w, vk_cmd_slot_t *s) {
  if (!s) return;
  kido_vk_tlas_journal_rollback(&s->tlas_ref_journal, w ? slot_rollback_tlas_blas_cb : NULL, w);
}

void slot_clear_tracking(vk_cmd_slot_t *s) {
  s->n_touched = 0;
  s->n_used_psos = 0;
  s->n_used_texs = 0;
  s->n_used_samps = 0;
  s->n_used_ds = 0;
  s->n_used_rpsos = 0;
  s->n_used_as = 0;
  s->n_saved_tex_layouts = 0;
  s->n_saved_buf_sync = 0;
}

bool slot_snapshot_tex_layouts(const worker_t *w, vk_cmd_slot_t *s) {
  s->n_saved_tex_layouts = 0u;
  s->n_saved_buf_sync = 0u;
  if (s->n_used_texs > 0u) {
    if (s->n_used_texs > s->cap_saved_tex_layouts) {
      if (s->n_used_texs > SIZE_MAX / sizeof(*s->saved_tex_layouts) ||
          s->n_used_texs > SIZE_MAX / sizeof(*s->saved_tex_sync) ||
          s->n_used_texs > SIZE_MAX / sizeof(*s->saved_tex_clear_masks) ||
          s->n_used_texs > SIZE_MAX / sizeof(*s->saved_tex_mip_counts)) {
        return false;
      }
      VkImageLayout (*nl)[16] = realloc(s->saved_tex_layouts, s->n_used_texs * sizeof(*nl));
      if (!nl) return false;
      s->saved_tex_layouts = nl;
      vk_sync_state_t (*ns)[16] = realloc(s->saved_tex_sync, s->n_used_texs * sizeof(*ns));
      if (!ns) return false;
      s->saved_tex_sync = ns;
      uint32_t *nc = realloc(s->saved_tex_clear_masks, s->n_used_texs * sizeof(*nc));
      if (!nc) return false;
      s->saved_tex_clear_masks = nc;
      uint8_t *nm = realloc(s->saved_tex_mip_counts, s->n_used_texs * sizeof(*nm));
      if (!nm) return false;
      s->saved_tex_mip_counts = nm;
      s->cap_saved_tex_layouts = s->n_used_texs;
    }
    for (size_t i = 0; i < s->n_used_texs; i++) {
      size_t tidx = s->used_tex_idx[i];
      if (tidx < w->textures_cap && w->textures[tidx].active && w->textures[tidx].backing) {
        const vk_image_backing_t *bk = w->textures[tidx].backing;
        uint32_t mips = bk->mip_levels;
        if (mips > 16u) mips = 16u;
        if (mips > 0u) {
          memcpy(s->saved_tex_layouts[i], bk->mip_layouts, (size_t)mips * sizeof(VkImageLayout));
          memcpy(s->saved_tex_sync[i], bk->mip_sync, (size_t)mips * sizeof(vk_sync_state_t));
        }
        s->saved_tex_mip_counts[i] = (uint8_t)mips;
        s->saved_tex_clear_masks[i] = vk_pack_backing_clear_state(bk);
      } else {
        s->saved_tex_mip_counts[i] = 0u;
        s->saved_tex_clear_masks[i] = 0u;
      }
    }
    s->n_saved_tex_layouts = s->n_used_texs;
  }
  if (s->n_touched > 0u) {
    if (s->n_touched > s->cap_saved_buf_sync) {
      if (s->n_touched > SIZE_MAX / sizeof(*s->saved_buf_sync)) return false;
      vk_sync_state_t *nb = realloc(s->saved_buf_sync, s->n_touched * sizeof(*nb));
      if (!nb) return false;
      s->saved_buf_sync = nb;
      s->cap_saved_buf_sync = s->n_touched;
    }
    for (size_t i = 0; i < s->n_touched; i++) {
      size_t bidx = s->touched_idx[i];
      if (bidx < w->buffers_cap && w->buffers[bidx].active) {
        s->saved_buf_sync[i] = w->buffers[bidx].sync;
      } else {
        memset(&s->saved_buf_sync[i], 0, sizeof(s->saved_buf_sync[i]));
      }
    }
    s->n_saved_buf_sync = s->n_touched;
  }
  return true;
}

void slot_restore_tex_layouts(worker_t *w, const vk_cmd_slot_t *s) {
  for (size_t i = 0; i < s->n_saved_tex_layouts && i < s->n_used_texs; i++) {
    size_t tidx = s->used_tex_idx[i];
    if (tidx < w->textures_cap && w->textures[tidx].active && w->textures[tidx].backing) {
      vk_image_backing_t *bk = w->textures[tidx].backing;
      uint32_t mips = s->saved_tex_mip_counts ? (uint32_t)s->saved_tex_mip_counts[i] : bk->mip_levels;
      if (mips > 16u) mips = 16u;
      if (mips > 0u) {
        memcpy(bk->mip_layouts, s->saved_tex_layouts[i], (size_t)mips * sizeof(VkImageLayout));
        memcpy(bk->mip_sync, s->saved_tex_sync[i], (size_t)mips * sizeof(vk_sync_state_t));
      }
      vk_unpack_backing_clear_state(bk, s->saved_tex_clear_masks[i]);
    }
  }
  for (size_t i = 0; i < s->n_saved_buf_sync && i < s->n_touched; i++) {
    size_t bidx = s->touched_idx[i];
    if (bidx < w->buffers_cap && w->buffers[bidx].active) {
      w->buffers[bidx].sync = s->saved_buf_sync[i];
    }
  }
}

void slot_destroy_deferred(worker_t *w, vk_cmd_slot_t *s) {
  for (size_t i = 0; i < s->n_deferred_pipes; i++) {
    vkDestroyPipeline(w->device, s->deferred_pipes[i], NULL);
  }
  s->n_deferred_pipes = 0;
  for (size_t i = 0; i < s->n_deferred_shaders; i++) {
    vkDestroyShaderModule(w->device, s->deferred_shaders[i], NULL);
  }
  s->n_deferred_shaders = 0;
  for (size_t i = 0; i < s->n_deferred_fbs; i++) {
    vkDestroyFramebuffer(w->device, s->deferred_fbs[i], NULL);
  }
  s->n_deferred_fbs = 0;
  for (size_t i = 0; i < s->n_deferred_rps; i++) {
    vkDestroyRenderPass(w->device, s->deferred_rps[i], NULL);
  }
  s->n_deferred_rps = 0;
  for (size_t i = 0; i < s->n_deferred_views; i++) {
    vkDestroyImageView(w->device, s->deferred_views[i], NULL);
  }
  s->n_deferred_views = 0;
  for (size_t i = 0; i < s->n_deferred_imgs; i++) {
    if (w->tex_vram_bytes >= s->deferred_imgs[i].alloc_bytes) {
      w->tex_vram_bytes -= s->deferred_imgs[i].alloc_bytes;
    } else {
      w->tex_vram_bytes = 0ULL;
    }
    if (s->deferred_imgs[i].image) vkDestroyImage(w->device, s->deferred_imgs[i].image, NULL);
    if (s->deferred_imgs[i].memory) vkFreeMemory(w->device, s->deferred_imgs[i].memory, NULL);
  }
  s->n_deferred_imgs = 0;
  for (size_t i = 0; i < s->n_deferred_as; i++) {
    if (s->deferred_as[i] && w->rt_fn.destroy_as) {
      w->rt_fn.destroy_as(w->device, s->deferred_as[i], NULL);
    }
  }
  s->n_deferred_as = 0;
  for (size_t i = 0; i < s->n_deferred_bufs; i++) {
    if (s->deferred_bufs[i].buffer) vkDestroyBuffer(w->device, s->deferred_bufs[i].buffer, NULL);
    if (s->deferred_bufs[i].memory) vkFreeMemory(w->device, s->deferred_bufs[i].memory, NULL);
  }
  s->n_deferred_bufs = 0;
  slot_release_deferred_tlas_blas_refs(w, s);
}

void slot_destroy_alias_scratches(worker_t *w, vk_cmd_slot_t *s) {
  if (!w || !s || !w->device) return;
  for (uint32_t i = 0u; i < s->n_alias_scratch; i++) {
    if (w->tex_vram_bytes >= s->alias_scratch[i].alloc_bytes) {
      w->tex_vram_bytes -= s->alias_scratch[i].alloc_bytes;
    } else {
      w->tex_vram_bytes = 0ULL;
    }
    if (s->alias_scratch[i].view) vkDestroyImageView(w->device, s->alias_scratch[i].view, NULL);
    if (s->alias_scratch[i].image) vkDestroyImage(w->device, s->alias_scratch[i].image, NULL);
    if (s->alias_scratch[i].memory) vkFreeMemory(w->device, s->alias_scratch[i].memory, NULL);
  }
  s->n_alias_scratch = 0u;
}

void worker_evict_idle_alias_scratches(worker_t *w) {
  if (!w || !w->device) return;
  for (size_t i = 0u; i < w->free_slots_len; i++) {
    vk_cmd_slot_t *s = w->free_slots[i];
    if (s && !s->in_flight && s->n_alias_scratch > 0u) {
      slot_destroy_alias_scratches(w, s);
    }
  }
}

void slot_close_sync_fd(vk_cmd_slot_t *s) {
  if (!s) return;
  if (s->sync_fd >= 0) {
    close(s->sync_fd);
    s->sync_fd = -1;
  }
  s->sync_fd_signaled = false;
  s->sync_fd_error = false;
}

void slot_export_sync_fd(worker_t *w, vk_cmd_slot_t *s) {
  slot_close_sync_fd(s);
  if (!w || !s || !w->has_ext_fence_fd || !w->pfn_get_fence_fd || !s->fence) return;
  VkFenceGetFdInfoKHR gfi = {
      .sType = VK_STRUCTURE_TYPE_FENCE_GET_FD_INFO_KHR,
      .fence = s->fence,
      .handleType = VK_EXTERNAL_FENCE_HANDLE_TYPE_SYNC_FD_BIT,
  };
  int fd = -1;
  if (w->pfn_get_fence_fd(w->device, &gfi, &fd) == VK_SUCCESS) {
    if (fd >= 0) {
      s->sync_fd = fd;
    } else {
      /* Per Vulkan spec, SYNC_FD export of an already-signaled fence returns -1. */
      s->sync_fd_signaled = true;
    }
  }
}

static VkResult sync_fd_check_signaled_status(int fd) {
#if defined(__linux__) && defined(SYNC_IOC_FILE_INFO)
  struct sync_file_info info;
  memset(&info, 0, sizeof(info));
  int r = ioctl(fd, SYNC_IOC_FILE_INFO, &info);
  if (r == 0) {
    if (info.status < 0) return VK_ERROR_DEVICE_LOST;
    if (info.status == 0) return VK_NOT_READY;
    return VK_SUCCESS;
  }
  if (errno != ENOTTY && errno != ENOSYS && errno != EPERM) {
    return VK_ERROR_DEVICE_LOST;
  }
#endif
  (void)fd;
  return VK_SUCCESS;
}

void slot_note_sync_fd_revents(vk_cmd_slot_t *s, short revents) {
  if (!s || s->sync_fd < 0 || s->sync_fd_signaled || s->sync_fd_error) return;
  if (revents & (POLLERR | POLLNVAL | POLLHUP)) {
    s->sync_fd_error = true;
    return;
  }
  if (revents & POLLIN) {
    VkResult st = sync_fd_check_signaled_status(s->sync_fd);
    if (st == VK_SUCCESS) s->sync_fd_signaled = true;
    else if (st != VK_NOT_READY) s->sync_fd_error = true;
  }
}

static VkResult slot_fence_poll_status(worker_t *w, vk_cmd_slot_t *s) {
  if (!s->has_gpu_cmd) return VK_SUCCESS;
  if (s->sync_fd_error) return VK_ERROR_DEVICE_LOST;
  if (s->sync_fd_signaled) return VK_SUCCESS;
  if (s->sync_fd >= 0) {
    struct pollfd pfd = {.fd = s->sync_fd, .events = POLLIN, .revents = 0};
    int pr = poll(&pfd, 1, 0);
    if (pr < 0) {
      if (errno == EINTR) return VK_NOT_READY;
      s->sync_fd_error = true;
      return VK_ERROR_DEVICE_LOST;
    }
    if (pr == 0) return VK_NOT_READY;
    if (pfd.revents & (POLLERR | POLLNVAL | POLLHUP)) {
      s->sync_fd_error = true;
      return VK_ERROR_DEVICE_LOST;
    }
    if (pfd.revents & POLLIN) {
      VkResult st = sync_fd_check_signaled_status(s->sync_fd);
      if (st == VK_SUCCESS) s->sync_fd_signaled = true;
      else if (st != VK_NOT_READY) s->sync_fd_error = true;
      return st;
    }
    return VK_NOT_READY;
  }
  return vkGetFenceStatus(w->device, s->fence);
}

static VkResult slot_wait_fence_ns(worker_t *w, vk_cmd_slot_t *s, uint64_t wait_ns) {
  if (!s->has_gpu_cmd) return VK_SUCCESS;
  if (s->sync_fd_error) return VK_ERROR_DEVICE_LOST;
  if (s->sync_fd_signaled) return VK_SUCCESS;
  if (s->sync_fd >= 0) {
    uint64_t deadline = (wait_ns == UINT64_MAX) ? UINT64_MAX : (monotonic_ns() + wait_ns);
    for (;;) {
      struct pollfd pfd = {.fd = s->sync_fd, .events = POLLIN, .revents = 0};
      struct timespec ts;
      struct timespec *pts = NULL;
      if (deadline != UINT64_MAX) {
        uint64_t now = monotonic_ns();
        uint64_t rem = (now >= deadline) ? 0ULL : (deadline - now);
        ts.tv_sec = (time_t)(rem / 1000000000ULL);
        ts.tv_nsec = (long)(rem % 1000000000ULL);
        pts = &ts;
      }
      int pr = ppoll(&pfd, 1, pts, NULL);
      if (pr > 0) {
        if (pfd.revents & (POLLERR | POLLNVAL | POLLHUP)) {
          s->sync_fd_error = true;
          return VK_ERROR_DEVICE_LOST;
        }
        if (pfd.revents & POLLIN) {
          VkResult st = sync_fd_check_signaled_status(s->sync_fd);
          if (st == VK_SUCCESS) {
            s->sync_fd_signaled = true;
            return VK_SUCCESS;
          }
          if (st == VK_NOT_READY) {
            if (deadline != UINT64_MAX && monotonic_ns() >= deadline) return VK_TIMEOUT;
            continue;
          }
          s->sync_fd_error = true;
          return st;
        }
        continue;
      }
      if (pr == 0) return VK_TIMEOUT;
      if (errno == EINTR) continue;
      s->sync_fd_error = true;
      return VK_ERROR_DEVICE_LOST;
    }
  }
  return vkWaitForFences(w->device, 1, &s->fence, VK_TRUE, wait_ns);
}

void cmd_slot_destroy(worker_t *w, vk_cmd_slot_t *s) {
  if (!s) return;
  slot_close_sync_fd(s);
  if (w->device) {
    slot_destroy_deferred(w, s);
    slot_destroy_alias_scratches(w, s);
    if (s->staging_ptr && s->staging_mem) {
      slot_scrub_staging(w, s);
      vkUnmapMemory(w->device, s->staging_mem);
      s->staging_ptr = NULL;
    }
    if (s->staging_buf) vkDestroyBuffer(w->device, s->staging_buf, NULL);
    if (s->staging_mem) {
      vkFreeMemory(w->device, s->staging_mem, NULL);
      if (w->staging_vram_bytes >= w->slot_staging_bytes) w->staging_vram_bytes -= w->slot_staging_bytes;
      else w->staging_vram_bytes = 0ULL;
    }
    free_cached_readback_vk_buffer(w, &s->present_rb);
    if (s->query_pool) vkDestroyQueryPool(w->device, s->query_pool, NULL);
    if (s->occ_query_pool) vkDestroyQueryPool(w->device, s->occ_query_pool, NULL);
    for (size_t i = 0; i < s->n_desc_pools; i++) {
      if (s->desc_pools[i].pool) vkDestroyDescriptorPool(w->device, s->desc_pools[i].pool, NULL);
    }
    if (s->fence) vkDestroyFence(w->device, s->fence, NULL);
    if (s->cmd_buf && w->cmd_pool) vkFreeCommandBuffers(w->device, w->cmd_pool, 1, &s->cmd_buf);
  }
  free(s->desc_pools);
  free(s->touched_idx);
  free(s->touched_written);
  free(s->used_pso_idx);
  free(s->used_tex_idx);
  free(s->used_samp_idx);
  free(s->used_ds_idx);
  free(s->saved_tex_layouts);
  free(s->saved_tex_sync);
  free(s->saved_tex_clear_masks);
  free(s->saved_tex_mip_counts);
  free(s->saved_buf_sync);
  free(s->used_rpso_idx);
  free(s->used_as_idx);
  free(s->deferred_pipes);
  free(s->deferred_shaders);
  free(s->deferred_views);
  free(s->deferred_rps);
  free(s->deferred_fbs);
  free(s->deferred_imgs);
  free(s->deferred_bufs);
  free(s->deferred_as);
  kido_vk_tlas_journal_destroy(&s->tlas_ref_journal);
  free(s);
}

bool inflight_reserve(worker_t *w, size_t need) {
  if (need <= w->inflight_cap) return true;
  size_t ncap = w->inflight_cap ? w->inflight_cap : KMTL_INIT_CMD_SLOTS;
  while (ncap < need) {
    if (ncap > SIZE_MAX / 2u) return false;
    ncap *= 2u;
  }
  if (ncap > SIZE_MAX / sizeof(*w->inflight)) return false;
  vk_cmd_slot_t **nr = malloc(ncap * sizeof(*nr));
  if (!nr) return false;
  for (size_t k = 0; k < w->slots_in_flight; k++) {
    nr[k] = w->inflight[(w->slot_head + k) % w->inflight_cap];
  }
  free(w->inflight);
  w->inflight = nr;
  w->inflight_cap = ncap;
  w->slot_head = 0;
  w->slot_tail = w->slots_in_flight;
  return true;
}

vk_cmd_slot_t *cmd_slot_create(worker_t *w, bool disable_ts_on_fail) {
  if (w->all_slots_len == w->all_slots_cap) {
    if (w->all_slots_cap > SIZE_MAX / 2u) return NULL;
    size_t ncap = w->all_slots_cap ? w->all_slots_cap * 2u : KMTL_INIT_CMD_SLOTS;
    if (ncap > SIZE_MAX / sizeof(*w->all_slots)) return NULL;
    vk_cmd_slot_t **na = realloc(w->all_slots, ncap * sizeof(*na));
    if (!na) return NULL;
    w->all_slots = na;
    w->all_slots_cap = ncap;
  }
  if (w->free_slots_cap < w->all_slots_len + 1u) {
    size_t ncap = w->free_slots_cap ? w->free_slots_cap : KMTL_INIT_CMD_SLOTS;
    while (ncap < w->all_slots_len + 1u) {
      if (ncap > SIZE_MAX / 2u) return NULL;
      ncap *= 2u;
    }
    if (ncap > SIZE_MAX / sizeof(*w->free_slots)) return NULL;
    vk_cmd_slot_t **nf = realloc(w->free_slots, ncap * sizeof(*nf));
    if (!nf) return NULL;
    w->free_slots = nf;
    w->free_slots_cap = ncap;
  }

  vk_cmd_slot_t *s = calloc(1, sizeof(*s));
  if (!s) return NULL;
  s->sync_fd = -1;
  vk_readback_buf_init(&s->present_rb);
  VkCommandBufferAllocateInfo cbai = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
      .commandPool = w->cmd_pool,
      .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
      .commandBufferCount = 1,
  };
  if (vkAllocateCommandBuffers(w->device, &cbai, &s->cmd_buf) != VK_SUCCESS) {
    cmd_slot_destroy(w, s);
    return NULL;
  }
  VkExportFenceCreateInfo efci = {
      .sType = VK_STRUCTURE_TYPE_EXPORT_FENCE_CREATE_INFO,
      .handleTypes = VK_EXTERNAL_FENCE_HANDLE_TYPE_SYNC_FD_BIT,
  };
  VkFenceCreateInfo fci = {
      .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO,
      .pNext = w->has_ext_fence_fd ? &efci : NULL,
  };
  if (vkCreateFence(w->device, &fci, NULL, &s->fence) != VK_SUCCESS) {
    if (w->has_ext_fence_fd) {
      w->has_ext_fence_fd = false;
      fci.pNext = NULL;
      if (vkCreateFence(w->device, &fci, NULL, &s->fence) != VK_SUCCESS) {
        cmd_slot_destroy(w, s);
        return NULL;
      }
    } else {
      cmd_slot_destroy(w, s);
      return NULL;
    }
  }
  if (!slot_append_desc_pool(w, s)) {
    cmd_slot_destroy(w, s);
    return NULL;
  }
  if (w->has_timestamps) {
    VkQueryPoolCreateInfo qpci = {
        .sType = VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO,
        .queryType = VK_QUERY_TYPE_TIMESTAMP,
        .queryCount = 2,
    };
    if (vkCreateQueryPool(w->device, &qpci, NULL, &s->query_pool) != VK_SUCCESS) {
      s->query_pool = VK_NULL_HANDLE;
      if (disable_ts_on_fail) {
        w->has_timestamps = false;
        for (size_t j = 0; j < w->all_slots_len; j++) {
          if (w->all_slots[j]->query_pool) {
            vkDestroyQueryPool(w->device, w->all_slots[j]->query_pool, NULL);
            w->all_slots[j]->query_pool = VK_NULL_HANDLE;
          }
        }
      }
    }
  }
  if (w->has_graphics) {
    VkQueryPoolCreateInfo oqpci = {
        .sType = VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO,
        .queryType = VK_QUERY_TYPE_OCCLUSION,
        .queryCount = KMTL_OCC_QUERY_CAP,
    };
    if (vkCreateQueryPool(w->device, &oqpci, NULL, &s->occ_query_pool) != VK_SUCCESS) {
      s->occ_query_pool = VK_NULL_HANDLE;
    }
  }
  w->all_slots[w->all_slots_len++] = s;
  return s;
}

void client_destroy_ro_const(worker_t *w, vk_client_t *c) {
  if (!c) return;
  vk_ro_const_t *rc = &c->ro_const;
  if (w && rc->alloc_bytes > 0ULL) {
    if (w->staging_vram_bytes >= rc->alloc_bytes) {
      w->staging_vram_bytes -= rc->alloc_bytes;
    } else {
      w->staging_vram_bytes = 0ULL;
    }
  }
  if (w && w->device != VK_NULL_HANDLE) {
    if (rc->ptr && rc->mem != VK_NULL_HANDLE) {
      vkUnmapMemory(w->device, rc->mem);
    }
    if (rc->buf != VK_NULL_HANDLE) {
      vkDestroyBuffer(w->device, rc->buf, NULL);
    }
    if (rc->mem != VK_NULL_HANDLE) {
      vkFreeMemory(w->device, rc->mem, NULL);
    }
  }
  free(rc->ent);
  memset(rc, 0, sizeof(*rc));
}

static bool client_ensure_ro_const(worker_t *w, vk_client_t *c) {
  if (!w || !c || w->device == VK_NULL_HANDLE) return false;
  vk_ro_const_t *rc = &c->ro_const;
  if (rc->buf != VK_NULL_HANDLE && rc->ptr != NULL && rc->ent != NULL) return true;
  if (rc->init_failed) return false;

  VkBufferCreateInfo bci = {
      .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
      .size = KMTL_RO_CONST_BYTES,
      .usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT |
               VK_BUFFER_USAGE_VERTEX_BUFFER_BIT,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
  };
  VkBuffer buf = VK_NULL_HANDLE;
  if (vkCreateBuffer(w->device, &bci, NULL, &buf) != VK_SUCCESS) {
    rc->init_failed = true;
    return false;
  }
  VkMemoryRequirements mr;
  vkGetBufferMemoryRequirements(w->device, buf, &mr);
  if (mr.size == 0ULL || !vram_budget_allows(w, mr.size)) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }
  int mt = find_memory_type(&w->mem_props, mr.memoryTypeBits,
                            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                VK_MEMORY_PROPERTY_HOST_COHERENT_BIT |
                                VK_MEMORY_PROPERTY_HOST_CACHED_BIT);
  if (mt < 0) {
    mt = find_memory_type(&w->mem_props, mr.memoryTypeBits,
                          VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                              VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
  }
  if (mt < 0) {
    vkDestroyBuffer(w->device, buf, NULL);
    rc->init_failed = true;
    return false;
  }
  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .allocationSize = mr.size,
      .memoryTypeIndex = (uint32_t)mt,
  };
  VkDeviceMemory mem = VK_NULL_HANDLE;
  void *ptr = NULL;
  if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS ||
      vkBindBufferMemory(w->device, buf, mem, 0u) != VK_SUCCESS ||
      vkMapMemory(w->device, mem, 0u, KMTL_RO_CONST_BYTES, 0u, &ptr) != VK_SUCCESS) {
    vkDestroyBuffer(w->device, buf, NULL);
    if (mem != VK_NULL_HANDLE) vkFreeMemory(w->device, mem, NULL);
    rc->init_failed = true;
    return false;
  }
  vk_ro_const_ent_t *ent = (vk_ro_const_ent_t *)calloc(KMTL_RO_CONST_CACHE_CAP, sizeof(*ent));
  if (!ent) {
    vkUnmapMemory(w->device, mem);
    vkDestroyBuffer(w->device, buf, NULL);
    vkFreeMemory(w->device, mem, NULL);
    rc->init_failed = true;
    return false;
  }
  rc->buf = buf;
  rc->mem = mem;
  rc->ptr = (uint8_t *)ptr;
  rc->size = KMTL_RO_CONST_BYTES;
  rc->alloc_bytes = mr.size;
  rc->cursor = 0ULL;
  rc->gen = 1u;
  rc->active_half = 0u;
  rc->half_inflight[0] = 0u;
  rc->half_inflight[1] = 0u;
  rc->ent = ent;
  w->staging_vram_bytes += mr.size;
  return true;
}

bool client_ro_const_stage(worker_t *w,
                           vk_cmd_slot_t *slot,
                           uint32_t client_id,
                           const uint8_t *src,
                           uint32_t len,
                           uint64_t align,
                           VkBuffer *out_buf,
                           uint64_t *out_off) {
  if (!w || !slot || !src || !out_buf || !out_off ||
      len == 0u || len > KMTL_RO_CONST_MAX_ITEM) {
    return false;
  }
  vk_client_t *cl = find_client(w, client_id);
  if (!cl || !client_ensure_ro_const(w, cl)) return false;

  vk_ro_const_t *rc = &cl->ro_const;
  uint64_t req_align = align ? align : 16ULL;
  uint64_t half_base = (uint64_t)rc->active_half * KMTL_RO_CONST_HALF_BYTES;
  uint64_t half_end = half_base + KMTL_RO_CONST_HALF_BYTES;
  uint64_t h = kido_vk_bytes_hash(src, len);
  uint32_t base = (uint32_t)h & KMTL_RO_CONST_CACHE_MASK;
  for (uint32_t p = 0u; p < 4u; p++) {
    const vk_ro_const_ent_t *e = &rc->ent[(base + p) & KMTL_RO_CONST_CACHE_MASK];
    if (e->gen != rc->gen) continue;
    if (e->len == len && e->hash == h &&
        (req_align <= 1ULL || (e->off % req_align) == 0ULL) &&
        (uint64_t)e->off >= half_base && (uint64_t)e->off <= rc->cursor &&
        (uint64_t)len <= rc->cursor - (uint64_t)e->off &&
        memcmp(rc->ptr + e->off, src, len) == 0) {
      slot->ro_const_half_mask |= (uint8_t)(1u << rc->active_half);
      *out_buf = rc->buf;
      *out_off = (uint64_t)e->off;
      return true;
    }
  }

  /* Cache-line align writes (64 B) to eliminate cross-CB host/GPU false sharing on append. */
  uint64_t alloc_align = (req_align > 64ULL) ? req_align : 64ULL;
  uint64_t off = align_up(rc->cursor, alloc_align);
  if (off < rc->cursor || off > half_end || (uint64_t)len > half_end - off) {
    uint32_t cur = rc->active_half;
    uint32_t other = cur ^ 1u;
    if (rc->half_inflight[cur] == 0u && (slot->ro_const_half_mask & (1u << cur)) == 0u) {
      rc->cursor = half_base;
      off = half_base;
    } else if (rc->half_inflight[other] == 0u &&
               (slot->ro_const_half_mask & (1u << other)) == 0u) {
      rc->active_half = other;
      half_base = (uint64_t)other * KMTL_RO_CONST_HALF_BYTES;
      half_end = half_base + KMTL_RO_CONST_HALF_BYTES;
      rc->cursor = half_base;
      off = half_base;
    } else {
      return false;
    }
    rc->gen++;
    if (rc->gen == 0u) {
      memset(rc->ent, 0, KMTL_RO_CONST_CACHE_CAP * sizeof(*rc->ent));
      rc->gen = 1u;
    }
    if ((uint64_t)len > half_end - off) return false;
  }

  memcpy(rc->ptr + off, src, len);
  w->stats.staging_copy_bytes += (uint64_t)len;
  rc->cursor = off + (uint64_t)len;

  uint32_t slot_idx = base;
  for (uint32_t p = 0u; p < 4u; p++) {
    uint32_t idx = (base + p) & KMTL_RO_CONST_CACHE_MASK;
    if (rc->ent[idx].gen != rc->gen) {
      slot_idx = idx;
      break;
    }
  }
  rc->ent[slot_idx] = (vk_ro_const_ent_t){
      .hash = h,
      .off = (uint32_t)off,
      .len = len,
      .gen = rc->gen,
  };
  slot->ro_const_half_mask |= (uint8_t)(1u << rc->active_half);
  *out_buf = rc->buf;
  *out_off = off;
  return true;
}

void cmd_slot_release_idle(worker_t *w, vk_cmd_slot_t *s) {
  if (!s) return;
  slot_close_sync_fd(s);
  /* Defer staging zeroization until cross-client reuse, client close, trim, or reset. */
  kido_vk_align_cache_reset(&s->align_cache);
  slot_clear_tracking(s);
  s->in_flight = false;
  s->is_chunk_part = false;
  s->has_gpu_cmd = false;
  s->had_timestamps = false;
  s->ro_const_half_mask = 0u;
  s->has_present = false;
  s->present_data_len = 0u;
  w->free_slots[w->free_slots_len++] = s;
}

vk_cmd_slot_t *cmd_slot_acquire_for_client(worker_t *w, uint32_t client_id) {
  if (!inflight_reserve(w, w->slots_in_flight + 1u)) return NULL;
  if (w->free_slots_len > 0) {
    if (client_id != 0u) {
      for (size_t i = w->free_slots_len; i > 0u; i--) {
        vk_cmd_slot_t *cand = w->free_slots[i - 1u];
        if (cand->staging_owner_cid == client_id) {
          w->free_slots[i - 1u] = w->free_slots[--w->free_slots_len];
          return cand;
        }
      }
      for (size_t i = w->free_slots_len; i > 0u; i--) {
        vk_cmd_slot_t *cand = w->free_slots[i - 1u];
        if (cand->staging_owner_cid == 0u) {
          w->free_slots[i - 1u] = w->free_slots[--w->free_slots_len];
          return cand;
        }
      }
    }
    return w->free_slots[--w->free_slots_len];
  }
  return cmd_slot_create(w, false);
}

vk_cmd_slot_t *cmd_slot_acquire(worker_t *w) {
  return cmd_slot_acquire_for_client(w, 0u);
}

void inflight_push(worker_t *w, vk_cmd_slot_t *s) {
  w->inflight[w->slot_tail] = s;
  w->slot_tail = (w->slot_tail + 1u) % w->inflight_cap;
  w->slots_in_flight++;
}

vk_cmd_slot_t *inflight_pop(worker_t *w) {
  vk_cmd_slot_t *s = w->inflight[w->slot_head];
  w->inflight[w->slot_head] = NULL;
  w->slot_head = (w->slot_head + 1u) % w->inflight_cap;
  w->slots_in_flight--;
  return s;
}

void cmd_slot_trim_idle(worker_t *w, size_t keep_max) {
  if (w->slots_in_flight != 0) return;
  size_t keep = (w->all_slots_len < keep_max) ? w->all_slots_len : keep_max;
  for (size_t i = keep; i < w->all_slots_len; i++) {
    cmd_slot_destroy(w, w->all_slots[i]);
    w->all_slots[i] = NULL;
  }
  w->all_slots_len = keep;
  w->free_slots_len = 0;
  for (size_t i = 0; i < keep; i++) {
    vk_cmd_slot_t *s = w->all_slots[i];
    slot_close_sync_fd(s);
    slot_scrub_staging(w, s);
    slot_destroy_deferred(w, s);
    slot_destroy_alias_scratches(w, s);
    slot_clear_tracking(s);
    slot_trim_desc_pools(w, s);
    s->in_flight = false;
    s->is_chunk_part = false;
    s->has_gpu_cmd = false;
    s->had_timestamps = false;
    s->ro_const_half_mask = 0u;
    w->free_slots[w->free_slots_len++] = s;
  }
  if (w->inflight && w->inflight_cap > 0) {
    memset(w->inflight, 0, w->inflight_cap * sizeof(*w->inflight));
  }
  w->slot_head = 0;
  w->slot_tail = 0;
}


void worker_bump_sync_epoch(worker_t *w) {
  if (!w || w->recording_cb) return;
  if (w->seamless.enabled && w->seamless.inflight_count > 0u) {
    kido_vk_seamless_poll_retire(w);
    if (w->seamless.inflight_count > 0u) return;
  }
  w->sync_epoch++;
  if (w->sync_epoch == 0ULL) {
    for (size_t i = 0; i < w->buffers_cap; i++) {
      if (w->buffers[i].active) memset(&w->buffers[i].sync, 0, sizeof(w->buffers[i].sync));
    }
    for (size_t i = 0; i < w->textures_cap; i++) {
      if (w->textures[i].active && w->textures[i].backing) {
        memset(w->textures[i].backing->mip_sync, 0, sizeof(w->textures[i].backing->mip_sync));
      }
    }
    w->sync_epoch = 1ULL;
  }
}


static int slot_dmabuf_sync_cb(int fd, uint64_t flags, void *ctx) {
  (void)ctx;
  return dmabuf_sync(fd, flags);
}

static bool retire_oldest_slot_deadline(worker_t *w,
                                        bool *out_had_deferred_flush,
                                        bool has_deadline,
                                        uint64_t deadline_ns,
                                        bool *out_timed_out) {
  if (out_timed_out) *out_timed_out = false;
  if (w->slots_in_flight == 0) return true;
  vk_cmd_slot_t *s = w->inflight[w->slot_head];

  if (s->has_gpu_cmd) {
    uint64_t wait_ns = worker_fence_timeout_ns(w);
    if (has_deadline) {
      uint64_t now = monotonic_ns();
      if (now >= deadline_ns) {
        VkResult sr = slot_fence_poll_status(w, s);
        if (sr != VK_SUCCESS) {
          if (sr != VK_NOT_READY) {
            vk_queue_t *eq = find_queue(w, s->queue_handle, s->client_id);
            if (eq) publish_queue_error(w, eq, s->queue_seq, KMTL_ERR_GPU);
            return false;
          }
          if (out_timed_out) *out_timed_out = true;
          return false;
        }
        wait_ns = 0;
      } else {
        uint64_t rem = deadline_ns - now;
        if (rem < wait_ns) wait_ns = rem;
      }
    }
    if (wait_ns > 0 || !has_deadline) {
      VkResult vr = slot_wait_fence_ns(w, s, wait_ns);
      if (vr == VK_TIMEOUT && has_deadline) {
        if (out_timed_out) *out_timed_out = true;
        return false;
      }
      if (vr != VK_SUCCESS) {
        /* Never reuse or destroy Vulkan objects while GPU execution may still be in flight. */
        vk_queue_t *eq = find_queue(w, s->queue_handle, s->client_id);
        if (eq) publish_queue_error(w, eq, s->queue_seq, KMTL_ERR_GPU);
        return false;
      }
    }
  }
  slot_close_sync_fd(s);

  uint64_t now = monotonic_ns();
  uint64_t t0 = s->submit_ns;
  uint64_t t1 = (now > t0) ? now : (t0 + 1ULL);
  if (s->has_gpu_cmd && s->had_timestamps && s->query_pool) {
    uint64_t ts[2] = {0, 0};
    VkResult qr = vkGetQueryPoolResults(w->device, s->query_pool, 0, 2, sizeof(ts), ts, sizeof(uint64_t),
                                        VK_QUERY_RESULT_64_BIT | VK_QUERY_RESULT_WAIT_BIT);
    if (qr == VK_SUCCESS) {
      uint64_t ticks = (ts[1] - ts[0]) & w->timestamp_mask;
      double dur_d = (double)ticks * w->timestamp_period_ns;
      uint64_t wall_ns = (now >= s->submit_ns) ? (now - s->submit_ns) : 0;
      if (dur_d >= 1.0 && dur_d <= (double)wall_ns + 1e9) {
        uint64_t dur_ns = (uint64_t)dur_d;
        t1 = now;
        t0 = (now >= dur_ns) ? (now - dur_ns) : 0;
      }
    }
  }

  slot_destroy_deferred(w, s);
  slot_reset_desc_pools(w, s);

  for (size_t i = 0; i < s->n_used_psos; i++) {
    size_t pidx = s->used_pso_idx[i];
    if (pidx < w->pipelines_cap) {
      vk_pipeline_t *p = &w->pipelines[pidx];
      if (p->inflight_refs > 0) p->inflight_refs--;
      if (p->inflight_refs == 0 && p->async_compile_refs == 0 && p->pending_destroy) {
        destroy_pipeline_slot_now(w, p);
      }
    }
  }
  s->n_used_psos = 0;

  for (size_t i = 0; i < s->n_used_rpsos; i++) {
    size_t ridx = s->used_rpso_idx[i];
    if (ridx < w->render_pipelines_cap) {
      vk_render_pipeline_t *rp = &w->render_pipelines[ridx];
      if (rp->inflight_refs > 0) rp->inflight_refs--;
      if (rp->inflight_refs == 0 && rp->async_compile_refs == 0 && rp->pending_destroy) {
        destroy_render_pipeline_slot_now(w, rp);
      }
    }
  }
  s->n_used_rpsos = 0;

  for (size_t i = 0; i < s->n_used_ds; i++) {
    size_t didx = s->used_ds_idx[i];
    if (didx < w->depth_stencils_cap) {
      vk_depth_stencil_t *ds = &w->depth_stencils[didx];
      if (ds->inflight_refs > 0) ds->inflight_refs--;
      if (ds->inflight_refs == 0 && ds->pending_destroy) {
        destroy_depth_stencil_slot_now(ds);
      }
    }
  }
  s->n_used_ds = 0;

  for (size_t i = 0; i < s->n_used_as; i++) {
    size_t aidx = s->used_as_idx[i];
    if (aidx < w->accel_structs_cap) {
      vk_accel_struct_t *as = &w->accel_structs[aidx];
      if (as->inflight_refs > 0) as->inflight_refs--;
      if (as->inflight_refs == 0 && as->tlas_refs == 0 && as->pending_destroy) {
        destroy_accel_struct_slot_now(w, as);
      }
    }
  }
  s->n_used_as = 0;

  for (size_t i = 0; i < s->n_used_samps; i++) {
    size_t sidx = s->used_samp_idx[i];
    if (sidx < w->samplers_cap) {
      vk_sampler_t *sp = &w->samplers[sidx];
      if (sp->inflight_refs > 0) sp->inflight_refs--;
      if (sp->inflight_refs == 0 && sp->pending_destroy) {
        destroy_sampler_slot_now(w, sp);
      }
    }
  }
  s->n_used_samps = 0;

  for (size_t i = 0; i < s->n_used_texs; i++) {
    size_t tidx = s->used_tex_idx[i];
    if (tidx < w->textures_cap) {
      vk_texture_t *tx = &w->textures[tidx];
      slot_unpin_tex_backing(w, tidx);
      if (tx->inflight_refs == 0 && tx->pending_destroy) {
        destroy_texture_slot_now(w, tx);
      }
    }
  }
  s->n_used_texs = 0;

  /* Post-submit GPU->CPU coherency sync and deferred buffer teardown. */
  bool dmabuf_sync_err = false;
  bool is_chunk_part = s->is_chunk_part;
  vk_client_t *slot_client = find_client(w, s->client_id);
  if (s->ro_const_half_mask != 0u) {
    if (slot_client) {
      if ((s->ro_const_half_mask & 1u) && slot_client->ro_const.half_inflight[0] > 0u) {
        slot_client->ro_const.half_inflight[0]--;
      }
      if ((s->ro_const_half_mask & 2u) && slot_client->ro_const.half_inflight[1] > 0u) {
        slot_client->ro_const.half_inflight[1]--;
      }
    }
    s->ro_const_half_mask = 0u;
  }
  bool client_has_comp = (slot_client != NULL && slot_client->comp_len > 0);
  (void)client_has_comp;
  for (size_t i = 0; i < s->n_touched; i++) {
    size_t bidx = s->touched_idx[i];
    if (bidx >= w->buffers_cap) continue;
    vk_buffer_t *b = &w->buffers[bidx];
    bool written = s->touched_written[i];
    if (b->inflight_refs > 0) b->inflight_refs--;
    if (written && b->inflight_write_refs > 0) b->inflight_write_refs--;

    if (vk_buf_is_guest_dmabuf(b)) {
      if (!b->pending_destroy &&
          !kido_vk_dmabuf_finish_gpu_retire(&b->dmabuf_sync_st, w->profile.dma_coherent,
                                            b->dmabuf_fd, vk_buf_gpu_inflight_refs(b),
                                            is_chunk_part && w->recording_cb,
                                            slot_dmabuf_sync_cb, NULL)) {
        dmabuf_sync_err = true;
      }
      if (b->inflight_refs == 0 && b->pending_destroy) {
        destroy_buffer_slot_now(w, b);
      }
      continue;
    }

    if (is_chunk_part) {
      if (b->inflight_refs == 0 && b->pending_destroy) {
        destroy_buffer_slot_now(w, b);
      }
      continue;
    }

    if (written && !b->pending_destroy && vk_buf_has_bar4(b)) {
      bool needs_bar4_flush = !((b->is_dmabuf || b->is_host_ptr) && w->profile.dma_coherent);
      if (b->inflight_write_refs > 0) {
        if (needs_bar4_flush) {
          /* A later already-submitted command buffer is also writing this buffer; defer sync. */
          if (!b->flush_deferred) {
            b->flush_deferred = true;
            w->deferred_flush_count++;
          }
          if (out_had_deferred_flush) *out_had_deferred_flush = true;
        }
      } else {
        if (b->flush_deferred) {
          b->flush_deferred = false;
          if (w->deferred_flush_count > 0) w->deferred_flush_count--;
        }
        if (b->is_dmabuf || b->is_host_ptr) {
          if (!w->profile.dma_coherent) {
#if defined(__aarch64__)
            if (client_has_comp && w->shm_base) {
              /* Guest may observe completion locklessly via BAR4 completion page without WAIT_QUEUE,
                 so PoC-invalidate GPU-written pages BEFORE advancing completed_seq. */
              arm64_flush_poc_parallel(w, w->shm_base + b->shm_offset, (size_t)b->aligned_len, true);
              if (b->gpu_dirty) {
                b->gpu_dirty = false;
                if (w->gpu_dirty_count > 0) w->gpu_dirty_count--;
              }
            } else {
              /* Defer GPU->CPU PoC invalidation until client sync point (WAIT_COMPLETED / WAIT_QUEUE). */
              if (!b->gpu_dirty) {
                b->gpu_dirty = true;
                w->gpu_dirty_count++;
              }
            }
#endif
          }
        } else if (b->mapped && w->shm_base) {
          memcpy(w->shm_base + b->shm_offset, b->mapped, (size_t)b->aligned_len);
        }
      }
    }
#if !defined(__aarch64__)
    /* Keep DMA_BUF_IOCTL_SYNC balanced for both read-only and read-write BAR4 dmabufs. */
    if (!b->pending_destroy && vk_buf_has_bar4(b) && b->is_dmabuf && !w->profile.dma_coherent &&
        b->inflight_refs == 0) {
      if (b->dmabuf_fd >= 0 &&
          dmabuf_sync(b->dmabuf_fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW) != 0) {
        dmabuf_sync_err = true;
      }
    }
#endif

    if (b->inflight_refs == 0 && b->pending_destroy) {
      destroy_buffer_slot_now(w, b);
    }
  }
  s->n_touched = 0;

  if (!is_chunk_part) {
    vk_queue_t *q = find_queue(w, s->queue_handle, s->client_id);
    if (q) {
      if (s->queue_seq > q->completed_seq) q->completed_seq = s->queue_seq;
      q->last_start_ns = t0;
      q->last_end_ns = t1;
      q->timings[s->queue_seq & 63u].seq = s->queue_seq;
      q->timings[s->queue_seq & 63u].gpu_start_ns = t0;
      q->timings[s->queue_seq & 63u].gpu_end_ns = t1;
    }

    if (s->has_present) {
      if (s->present_rb.ptr && s->present_data_len > 0u) {
        if (sync_cached_readback_for_cpu(w, &s->present_rb, (size_t)s->present_data_len)) {
          (void)kido_vk_display_publish(&w->display,
                                        s->present_width,
                                        s->present_height,
                                        s->present_mtl_pf,
                                        s->present_bpr,
                                        s->present_rb.ptr,
                                        (size_t)s->present_data_len,
                                        now / 1000ULL);
          if (!finish_cached_readback_cpu(w, &s->present_rb)) {
            free_cached_readback_vk_buffer(w, &s->present_rb);
          }
        }
      }
      if (w->surfaces_init) {
        kmtl_surface_t *psurf = kmtl_surface_find(&w->surfaces, s->present_surface_handle, s->client_id);
        if (psurf) {
          (void)kmtl_surface_finish_present(psurf, s->present_slot_idx, s->present_slot_gen);
        }
      }
      s->has_present = false;
      s->present_data_len = 0u;
    }
  }

  vk_cmd_slot_t *popped = inflight_pop(w);
  cmd_slot_release_idle(w, popped);
  if (w->slots_in_flight == 0) {
    if (!is_chunk_part) {
      w->deferred_flush_count = 0;
    }
    if (!w->recording_cb) {
      worker_bump_sync_epoch(w);
    }
  }
  if (!is_chunk_part) {
    publish_all_pending_completions(w);
  }
  return !dmabuf_sync_err;
}

bool retire_oldest_slot(worker_t *w, bool *out_had_deferred_flush) {
  return retire_oldest_slot_deadline(w, out_had_deferred_flush, false, 0, NULL);
}

bool poll_retire_completed(worker_t *w) {
  if (!w->recording_cb && !deferred_cb_drain_ready(w)) return false;
  worker_web_rb_harvest(w, false);
  while (w->slots_in_flight > 0) {
    vk_cmd_slot_t *s = w->inflight[w->slot_head];
    VkResult sr = slot_fence_poll_status(w, s);
    if (sr == VK_SUCCESS) {
      if (!retire_oldest_slot(w, NULL)) return false;
    } else if (sr == VK_NOT_READY) {
      break;
    } else {
      vk_queue_t *eq = find_queue(w, s->queue_handle, s->client_id);
      if (eq) publish_queue_error(w, eq, s->queue_seq, KMTL_ERR_GPU);
      return false;
    }
  }
  return true;
}

bool drain_all_inflight_timeout(worker_t *w, uint64_t timeout_ms, bool *out_timed_out) {
  if (out_timed_out) *out_timed_out = false;
  bool has_deadline = (timeout_ms > 0);
  uint64_t deadline_ns = 0;
  if (has_deadline) {
    uint64_t now = monotonic_ns();
    uint64_t add = (timeout_ms > UINT64_MAX / 1000000ULL) ? UINT64_MAX : (timeout_ms * 1000000ULL);
    deadline_ns = (add > UINT64_MAX - now) ? UINT64_MAX : (now + add);
  }
  if (w->deferred_cb_len > 0u) {
    if (!deferred_cb_drain_all(w, has_deadline, deadline_ns, out_timed_out)) {
      return false;
    }
  }
  if (w->slots_in_flight == 0) return true;
  while (w->slots_in_flight > 0) {
    if (!retire_oldest_slot_deadline(w, NULL, has_deadline, deadline_ns, out_timed_out)) {
      return false;
    }
  }
  return true;
}

bool drain_all_inflight(worker_t *w) {
  return drain_all_inflight_timeout(w, 0, NULL);
}

bool drain_inflight_for_buf(worker_t *w, size_t bidx) {
  if (!w || bidx >= w->buffers_cap || !w->buffers[bidx].active) return true;
  if (!w->recording_deferred_cb && !w->executing_deferred_cb && w->deferred_cb_len > 0u &&
      w->buffers[bidx].deferred_write_refs > 0u) {
    if (!deferred_cb_drain_all(w, false, 0ULL, NULL)) return false;
  }
  if (!poll_retire_completed(w)) return false;
  while (w->slots_in_flight > 0 && bidx < w->buffers_cap &&
         w->buffers[bidx].active && w->buffers[bidx].inflight_write_refs > 0u) {
    if (!retire_oldest_slot(w, NULL)) return false;
  }
  return true;
}

bool drain_inflight_for_buf_any(worker_t *w, size_t bidx) {
  if (!w || bidx >= w->buffers_cap || !w->buffers[bidx].active) return true;
  if (!w->recording_deferred_cb && !w->executing_deferred_cb && w->deferred_cb_len > 0u) {
    if (!deferred_cb_drain_all(w, false, 0ULL, NULL)) return false;
  }
  if (!poll_retire_completed(w)) return false;
  while (w->slots_in_flight > 0 && bidx < w->buffers_cap &&
         w->buffers[bidx].active && vk_buf_gpu_inflight_refs(&w->buffers[bidx]) > 0u) {
    if (!retire_oldest_slot(w, NULL)) return false;
  }
  return true;
}

bool drain_inflight_for_backing(worker_t *w, const vk_image_backing_t *bk) {
  if (!w || !bk) return true;
  if (!w->recording_deferred_cb && w->deferred_cb_len > 0u) {
    if (!deferred_cb_drain_all(w, false, 0ULL, NULL)) return false;
  }
  if (!poll_retire_completed(w)) return false;
  while (w->slots_in_flight > 0 && bk->inflight_refs > 0u) {
    if (!retire_oldest_slot(w, NULL)) return false;
  }
  if (w->seamless.enabled && !kido_vk_seamless_drain_backing(w, bk)) {
    return false;
  }
  return true;
}

bool drain_client_inflight(worker_t *w, uint32_t cid) {
  if (w->deferred_cb_len > 0u) {
    bool has_cid = false;
    for (vk_deferred_cb_t *cb = w->deferred_cb_head; cb; cb = cb->next) {
      if (cb->req.client_id == cid) { has_cid = true; break; }
    }
    if (has_cid && !deferred_cb_drain_all(w, false, 0ULL, NULL)) return false;
  }
  /* Retire FIFO slots up to the last in-flight slot belonging to cid. */
  size_t last_rel = 0;
  bool found = false;
  for (size_t k = 0; k < w->slots_in_flight; k++) {
    size_t idx = (w->slot_head + k) % w->inflight_cap;
    if (w->inflight[idx]->client_id == cid) {
      last_rel = k + 1u;
      found = true;
    }
  }
  if (!found) {
    if (w->deferred_flush_count > 0 && w->slots_in_flight > 0) return drain_all_inflight(w);
    return true;
  }
  bool had_def = false;
  for (size_t k = 0; k < last_rel; k++) {
    if (!retire_oldest_slot(w, &had_def)) return false;
  }
  if ((had_def || w->deferred_flush_count > 0) && w->slots_in_flight > 0) return drain_all_inflight(w);
  return true;
}

bool retire_up_to_queue_seq(worker_t *w, vk_queue_t *q, uint64_t target_seq) {
  if (w->deferred_cb_len > 0u && q->completed_seq < target_seq) {
    if (!deferred_cb_drain_all(w, false, 0ULL, NULL)) return false;
  }
  bool had_deferred_flush = false;
  while (w->slots_in_flight > 0 && q->completed_seq < target_seq) {
    bool slot_def = false;
    if (!retire_oldest_slot(w, &slot_def)) return false;
    if (slot_def) had_deferred_flush = true;
  }
  if ((had_deferred_flush || w->deferred_flush_count > 0) && w->slots_in_flight > 0) {
    /* Ensure any buffer also written by a subsequent pipelined CB is fully flushed before return. */
    return drain_all_inflight(w);
  }
  return true;
}


bool submit_oneshot_sync_cmd(worker_t *w, VkCommandBuffer cb, VkFence fence) {
  if (w->aux_gpu_fault) return false;
  if (vkEndCommandBuffer(cb) != VK_SUCCESS) return false;
  vkResetFences(w->device, 1, &fence);
  VkSubmitInfo si = {
      .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
      .commandBufferCount = 1,
      .pCommandBuffers = &cb,
  };
  if (vkQueueSubmit(w->queue, 1, &si, fence) != VK_SUCCESS) {
    w->aux_gpu_fault = true;
    return false;
  }
  w->stats.queue_submits++;
  if (vkWaitForFences(w->device, 1, &fence, VK_TRUE, worker_fence_timeout_ns(w)) != VK_SUCCESS) {
    w->aux_gpu_fault = true;
    return false;
  }
  if (w->slots_in_flight == 0u && !w->recording_cb) {
    worker_bump_sync_epoch(w);
  }
  return true;
}

