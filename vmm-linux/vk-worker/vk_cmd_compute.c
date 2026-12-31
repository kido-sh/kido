/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_commit_internal.h"

static inline uint32_t pso_compute_writable_buf_mask(const vk_pipeline_t *pso) {
  uint32_t all_b = pso->binding_mask | pso->spv_info.buf_mask[0];
  uint32_t ubo_b = pso->spv_ubo_buf_mask & ~pso->binding_mask;
  return all_b & (((~pso->readonly_mask) | pso->spv_writable_buf_mask) & ~ubo_b);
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

  /* Deduplicate bound buffers (including any indirect-args buffer) into one merged barrier per buffer. */
  size_t ub_idx[KMTL_MAX_BUFFER_SLOTS + 1u];
  VkPipelineStageFlags2 ub_stg[KMTL_MAX_BUFFER_SLOTS + 1u];
  VkAccessFlags2 ub_acc[KMTL_MAX_BUFFER_SLOTS + 1u];
  bool ub_wr[KMTL_MAX_BUFFER_SLOTS + 1u];
  uint32_t n_ub = 0u;
  if (indirect_buf_idx >= 0 && (size_t)indirect_buf_idx < w->buffers_cap &&
      w->buffers[indirect_buf_idx].active) {
    ub_idx[0] = (size_t)indirect_buf_idx;
    ub_stg[0] = VK_PIPELINE_STAGE_2_DRAW_INDIRECT_BIT;
    ub_acc[0] = VK_ACCESS_2_INDIRECT_COMMAND_READ_BIT;
    ub_wr[0] = false;
    n_ub = 1u;
  }
  uint32_t all_buf_mask = cur_pso->binding_mask | cur_pso->spv_info.buf_mask[0];
  uint32_t ubo_buf_mask = cur_pso->spv_ubo_buf_mask & ~cur_pso->binding_mask;
  uint32_t wr_buf_mask = pso_compute_writable_buf_mask(cur_pso);
  for (uint32_t bm = all_buf_mask; bm != 0u; bm &= (bm - 1u)) {
    uint32_t s = (uint32_t)__builtin_ctz(bm);
    if (bound_is_bytes[s] || bound_buf_idx[s] < 0) continue;
    bool is_ubo = (ubo_buf_mask & (1u << s)) != 0u;
    bool is_wr = (wr_buf_mask & (1u << s)) != 0u;
    VkAccessFlags2 slot_acc =
        is_ubo ? VK_ACCESS_2_UNIFORM_READ_BIT
               : (is_wr ? (VK_ACCESS_2_SHADER_STORAGE_READ_BIT | VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT)
                        : VK_ACCESS_2_SHADER_STORAGE_READ_BIT);
    size_t bidx = (size_t)bound_buf_idx[s];
    bool found = false;
    for (uint32_t k = 0u; k < n_ub; k++) {
      if (ub_idx[k] == bidx) {
        ub_stg[k] |= VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT;
        ub_acc[k] |= slot_acc;
        if (is_wr) ub_wr[k] = true;
        found = true;
        break;
      }
    }
    if (!found && n_ub < (KMTL_MAX_BUFFER_SLOTS + 1u)) {
      ub_idx[n_ub] = bidx;
      ub_stg[n_ub] = VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT;
      ub_acc[n_ub] = slot_acc;
      ub_wr[n_ub] = is_wr;
      n_ub++;
    }
  }
  for (uint32_t k = 0u; k < n_ub; k++) {
    vk_barrier_buf_access(w, cmd_buf, &batch, &w->buffers[ub_idx[k]],
                          ub_stg[k], ub_acc[k], ub_wr[k],
                          enc_id, concurrent);
  }

  /* Deduplicate bound textures and ensure deferred clears + layout transitions. */
  vk_image_backing_t *ut_bk[KMTL_VK_MAX_GFX_TEXTURES];
  uint32_t ut_base[KMTL_VK_MAX_GFX_TEXTURES];
  uint32_t ut_cnt[KMTL_VK_MAX_GFX_TEXTURES];
  bool ut_stor[KMTL_VK_MAX_GFX_TEXTURES];
  uint32_t n_ut = 0u;
  for (uint32_t tm = cur_pso->spv_info.tex_mask[0]; tm != 0u; tm &= (tm - 1u)) {
    uint32_t t = (uint32_t)__builtin_ctz(tm);
    if (comp_tex_idx[t] < 0) continue;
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
  w->stats.compute_barriers += (uint64_t)batch.flush_count;
  return true;
}

static bool ensure_compute_set_bytes_staged(vk_commit_ctx_t *ctx, const vk_pipeline_t *cur_pso) {
  uint32_t used_buf = cur_pso->binding_mask | cur_pso->spv_info.buf_mask[0];
  uint32_t wr_buf_mask = pso_compute_writable_buf_mask(cur_pso);
  uint32_t promote = wr_buf_mask & ctx->bound_bytes_cached_mask;
  if (promote != 0u) {
    ctx->bound_bytes_unstaged_mask |= promote;
    ctx->bound_bytes_cached_mask &= ~promote;
    ctx->bound_bytes_ro_mask &= ~promote;
  }
  uint32_t pending = used_buf & ctx->bound_bytes_unstaged_mask;
  if (pending == 0u) return true;

  worker_t *w = ctx->w;
  bool retried_reset = false;
  bool retried_flush = false;

  while (pending != 0u) {
    uint32_t s = (uint32_t)__builtin_ctz(pending);
    uint32_t sbit = 1u << s;
    bool is_wr = (wr_buf_mask & sbit) != 0u;
    uint32_t len = ctx->bound_bytes_len[s];
    /* Always satisfy both SSBO and UBO alignment so a slot staged for an SSBO PSO can be reused by a UBO PSO. */
    uint64_t req_align = ctx->g_bytes_align;
    uint64_t sb_hash = 0ULL;
    uint64_t cached_off = 0ULL;
    if (!is_wr && len > 0u && len <= KMTL_RO_CONST_MAX_ITEM &&
        client_ro_const_stage(w, ctx->slot, ctx->req->client_id, ctx->bound_bytes_src[s], len,
                              req_align, &ctx->ro_const_buf, &cached_off)) {
      ctx->bound_bytes_off[s] = cached_off;
      ctx->bound_bytes_unstaged_mask &= ~sbit;
      ctx->bound_bytes_written_mask &= ~sbit;
      ctx->bound_bytes_cached_mask |= sbit;
      ctx->bound_bytes_ro_mask |= sbit;
      ctx->comp.dirty_buf_mask |= sbit;
      pending &= (pending - 1u);
      continue;
    }
    if (!is_wr && len > 0u && len <= KMTL_SB_CACHE_MAX_BYTES &&
        ctx->slot->staging_ptr != NULL &&
        sb_cache_lookup(&ctx->sb_cache, ctx->slot->staging_ptr, ctx->staging_cursor,
                        ctx->bound_bytes_src[s], len, req_align, &sb_hash, &cached_off)) {
      ctx->bound_bytes_off[s] = cached_off;
      ctx->bound_bytes_unstaged_mask &= ~sbit;
      ctx->bound_bytes_written_mask &= ~sbit;
      ctx->bound_bytes_cached_mask |= sbit;
      ctx->bound_bytes_ro_mask &= ~sbit;
      ctx->comp.dirty_buf_mask |= sbit;
      pending &= (pending - 1u);
      continue;
    }
    if (!slot_ensure_staging(w, ctx->slot)) {
      ctx->bad = true;
      ctx->bad_status = KMTL_ERR_NOMEM;
      ctx->gpu_fatal = ctx->did_intermediate_flush;
      ctx->bad_reason = "failed to allocate slot staging buffer";
      return false;
    }
    uint64_t off = align_up(ctx->staging_cursor, req_align);
    if (off + len > w->slot_staging_bytes) {
      if (!ctx->any_gpu_cmd && !retried_reset) {
        retried_reset = true;
        ctx->staging_cursor = 0ULL;
        kido_vk_align_cache_reset(&ctx->slot->align_cache);
        sb_cache_reset(&ctx->sb_cache);
        ctx->bound_bytes_unstaged_mask = ctx->bound_is_bytes_mask;
        ctx->bound_bytes_written_mask = 0u;
        ctx->bound_bytes_cached_mask = 0u;
        ctx->bound_bytes_ro_mask = 0u;
        pending = used_buf & ctx->bound_bytes_unstaged_mask;
        continue;
      }
      if (ctx->any_gpu_cmd && !retried_flush) {
        retried_flush = true;
        if (!vk_commit_flush_chunk_async(ctx)) {
          ctx->bad = true;
          ctx->gpu_fatal = true;
          ctx->bad_reason = "intermediate command buffer chunk flush failed";
          return false;
        }
        pending = used_buf & ctx->bound_bytes_unstaged_mask;
        continue;
      }
      ctx->bad = true;
      ctx->gpu_fatal = ctx->did_intermediate_flush;
      ctx->bad_reason = "staging buffer exhausted for setBytes";
      return false;
    }
    if (len > 0u) {
      memcpy(ctx->slot->staging_ptr + off, ctx->bound_bytes_src[s], len);
      w->stats.staging_copy_bytes += (uint64_t)len;
      if (!is_wr && len <= KMTL_SB_CACHE_MAX_BYTES) {
        if (sb_hash == 0ULL) sb_hash = sb_cache_hash(ctx->bound_bytes_src[s], len);
        sb_cache_insert(&ctx->sb_cache, sb_hash, len, off);
        ctx->bound_bytes_cached_mask |= sbit;
      } else {
        ctx->bound_bytes_cached_mask &= ~sbit;
      }
    } else {
      ctx->bound_bytes_cached_mask &= ~sbit;
    }
    ctx->bound_bytes_ro_mask &= ~sbit;
    ctx->staging_cursor = off + len;
    slot_note_staging_write(ctx->slot, ctx->staging_cursor);
    ctx->bound_bytes_off[s] = off;
    ctx->bound_bytes_unstaged_mask &= ~sbit;
    ctx->bound_bytes_written_mask &= ~sbit;
    ctx->comp.dirty_buf_mask |= sbit;
    pending &= (pending - 1u);
  }
  return true;
}

static bool record_compute_dispatch_bindings(vk_commit_ctx_t *ctx,
                                             vk_pipeline_t *cur_pso,
                                             VkPipeline pipe) {
  worker_t *w = ctx->w;
  vk_cmd_slot_t *slot = ctx->slot;
  VkCommandBuffer cmd_buf = ctx->cmd_buf;
  vk_comp_hw_state_t *hw = &ctx->comp_hw;

  bool has_desc = stage_has_bindings(&cur_pso->spv_info, 0u, cur_pso->binding_mask);
  if (has_desc) {
    uint32_t used_buf = cur_pso->binding_mask | cur_pso->spv_info.buf_mask[0];
    uint32_t used_tex = cur_pso->spv_info.tex_mask[0];
    uint32_t used_samp = cur_pso->spv_info.samp_mask[0];
    uint32_t used_accel = cur_pso->spv_info.accel_mask[0];
    bool has_imm = (cur_pso->immediate_size > 0u);
    if (!ctx->comp.last_buf_mode_valid ||
        ctx->comp.last_is_binary != cur_pso->is_binary ||
        ctx->comp.last_has_imm != has_imm) {
      ctx->comp.dirty_buf_mask = ~0u;
    }
    bool same_layout = hw->desc_valid && hw->bound_desc_layout == cur_pso->pipe_layout;
    if (same_layout && used_tex != 0u) {
      for (uint32_t tm = used_tex & ~ctx->comp.dirty_tex_mask; tm != 0u; tm &= (tm - 1u)) {
        uint32_t ts = (uint32_t)__builtin_ctz(tm);
        if ((hw->pushed_tex_valid_mask & (1u << ts)) == 0u) {
          ctx->comp.dirty_tex_mask |= (1u << ts);
          continue;
        }
        bool is_stor = (cur_pso->spv_info.storage_tex_mask[0] & (1u << ts)) != 0u;
        VkImageLayout cur_il =
            is_stor ? VK_IMAGE_LAYOUT_GENERAL : VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
        if (hw->pushed_tex_layout[ts] != cur_il) {
          ctx->comp.dirty_tex_mask |= (1u << ts);
        }
      }
    }
    uint32_t eff_buf = same_layout ? (ctx->comp.dirty_buf_mask & used_buf) : used_buf;
    uint32_t eff_tex = same_layout ? (ctx->comp.dirty_tex_mask & used_tex) : used_tex;
    uint32_t eff_samp = same_layout ? (ctx->comp.dirty_samp_mask & used_samp) : used_samp;
    uint32_t eff_accel = same_layout ? (ctx->comp.dirty_accel_mask & used_accel) : used_accel;

    if (same_layout && (eff_buf | eff_tex | eff_samp | eff_accel) == 0u &&
        (used_buf & ~hw->pushed_buf_valid_mask) == 0u &&
        (used_tex & ~hw->pushed_tex_valid_mask) == 0u &&
        (used_samp & ~hw->pushed_samp_valid_mask) == 0u &&
        used_accel == 0u) {
      w->stats.compute_desc_cache_skips++;
    } else {
      bool partial_push = same_layout && cur_pso->ds_is_push &&
                          w->has_push_descriptors && w->pfn_cmd_push_descriptor_set != NULL;
      if (!bind_stage_descriptor_set_ex(
              w, slot, VK_PIPELINE_BIND_POINT_COMPUTE, cur_pso->pipe_layout, cur_pso->ds_layout,
              cur_pso->ds_is_push, 0u, &cur_pso->spv_info, cur_pso->binding_mask,
              cur_pso->is_binary, has_imm, &ctx->staging_cursor,
              ctx->bound_buf_idx, ctx->bound_off, ctx->bound_is_bytes, ctx->bound_bytes_off,
              ctx->bound_bytes_len, ctx->comp_tex_idx, ctx->comp_samp_idx, ctx->comp_accel_idx,
              NULL, NULL, NULL,
              partial_push ? eff_buf : ~0u,
              partial_push ? eff_tex : ~0u,
              partial_push ? eff_samp : ~0u,
              partial_push ? eff_accel : ~0u,
              hw, ctx->ro_const_buf, ctx->bound_bytes_ro_mask)) {
        comp_hw_invalidate(hw);
        ctx->bad = true;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        ctx->bad_reason = "vkAllocateDescriptorSets failed";
        return false;
      }
      ctx->comp.last_buf_mode_valid = true;
      ctx->comp.last_is_binary = cur_pso->is_binary;
      ctx->comp.last_has_imm = has_imm;
      ctx->comp.dirty_buf_mask &= ~used_buf;
      ctx->comp.dirty_tex_mask &= ~used_tex;
      ctx->comp.dirty_samp_mask &= ~used_samp;
      ctx->comp.dirty_accel_mask &= ~used_accel;
    }
  }

  if (cur_pso->has_push_constants) {
    if (cur_pso->immediate_size > 0u) {
      uint8_t pc_buf[KIDO_AIR2_MAX_IMMEDIATE_BYTES];
      uint32_t s = cur_pso->immediate_slot;
      const uint8_t *bmapped = NULL;
      uint64_t blen = 0ULL;
      uint64_t boff = 0ULL;
      bool bdirty = false;
      /* Restrict immediate push constants to setBytes or CPU-mapped buffers only. */
      if (!ctx->bound_is_bytes[s] && ctx->bound_buf_idx[s] >= 0 &&
          (size_t)ctx->bound_buf_idx[s] < w->buffers_cap &&
          w->buffers[ctx->bound_buf_idx[s]].active) {
        const vk_buffer_t *b = &w->buffers[ctx->bound_buf_idx[s]];
        bmapped = buf_cpu_read_ptr(w, b);
        blen = b->aligned_len;
        boff = ctx->bound_off[s];
        bdirty = b->gpu_dirty;
      }
      if (!kido_vk_pack_immediate_push_data(
              cur_pso->immediate_size, w->props.limits.maxPushConstantsSize, ctx->bound_is_bytes[s],
              ctx->bound_bytes_src[s], ctx->bound_bytes_len[s], bmapped, blen, boff, bdirty, pc_buf,
              sizeof(pc_buf))) {
        ctx->bad = true;
        ctx->gpu_fatal = ctx->gpu_fatal || ctx->did_intermediate_flush;
        ctx->bad_reason = "failed to pack compute immediate push constants";
        return false;
      }
      uint32_t pc_size = cur_pso->immediate_size;
      if (pc_size > 0u && pc_size <= sizeof(hw->bound_pc_data)) {
        bool need_pc = !hw->pc_valid ||
                       hw->bound_pc_layout != cur_pso->pipe_layout ||
                       hw->bound_pc_size != pc_size ||
                       memcmp(hw->bound_pc_data, pc_buf, pc_size) != 0;
        if (need_pc) {
          vkCmdPushConstants(cmd_buf, cur_pso->pipe_layout, VK_SHADER_STAGE_COMPUTE_BIT, 0u,
                             pc_size, pc_buf);
          if (hw->desc_valid && hw->bound_desc_layout != cur_pso->pipe_layout) {
            hw->desc_valid = false;
            hw->bound_desc_layout = VK_NULL_HANDLE;
            hw->pushed_buf_valid_mask = 0u;
            hw->pushed_tex_valid_mask = 0u;
            hw->pushed_samp_valid_mask = 0u;
          }
          hw->pc_valid = true;
          ctx->comp.ptr_pc_dirty = true;
          hw->bound_pc_layout = cur_pso->pipe_layout;
          hw->bound_pc_size = pc_size;
          memcpy(hw->bound_pc_data, pc_buf, pc_size);
        }
      }
    } else {
      uint32_t pc_size = (uint32_t)sizeof(ctx->comp.ptr_pc);
      bool same_pc_hdr = hw->pc_valid &&
                         hw->bound_pc_layout == cur_pso->pipe_layout &&
                         hw->bound_pc_size == pc_size;
      bool need_pc = !same_pc_hdr ||
                     (ctx->comp.ptr_pc_dirty &&
                      memcmp(hw->bound_pc_data, ctx->comp.ptr_pc, pc_size) != 0);
      if (need_pc) {
        vkCmdPushConstants(cmd_buf, cur_pso->pipe_layout, VK_SHADER_STAGE_COMPUTE_BIT, 0u,
                           pc_size, ctx->comp.ptr_pc);
        if (hw->desc_valid && hw->bound_desc_layout != cur_pso->pipe_layout) {
          hw->desc_valid = false;
          hw->bound_desc_layout = VK_NULL_HANDLE;
          hw->pushed_buf_valid_mask = 0u;
          hw->pushed_tex_valid_mask = 0u;
          hw->pushed_samp_valid_mask = 0u;
        }
        hw->pc_valid = true;
        hw->bound_pc_layout = cur_pso->pipe_layout;
        hw->bound_pc_size = pc_size;
        memcpy(hw->bound_pc_data, ctx->comp.ptr_pc, pc_size);
      }
      ctx->comp.ptr_pc_dirty = false;
    }
  }

  if (pipe != hw->bound_pipe || cur_pso->pipe_layout != hw->bound_pipe_layout) {
    vkCmdBindPipeline(cmd_buf, VK_PIPELINE_BIND_POINT_COMPUTE, pipe);
    hw->bound_pipe = pipe;
    hw->bound_pipe_layout = cur_pso->pipe_layout;
  } else {
    w->stats.compute_pipe_bind_skips++;
  }
  return true;
}

void vk_cmd_record_end_compute(vk_commit_ctx_t *ctx) {
  ctx->in_comp_concurrent = false;
  ctx->cur_pso_idx = -1;
  memset(&ctx->comp, 0, sizeof(ctx->comp));
  comp_enc_mark_all_dirty(&ctx->comp);
  memset(ctx->bound_is_bytes, 0, sizeof(ctx->bound_is_bytes));
  ctx->bound_is_bytes_mask = 0u;
  ctx->bound_bytes_unstaged_mask = 0u;
  ctx->bound_bytes_written_mask = 0u;
  ctx->bound_bytes_cached_mask = 0u;
  ctx->bound_bytes_ro_mask = 0u;
  memset(ctx->bound_bytes_src, 0, sizeof(ctx->bound_bytes_src));
  memset(ctx->bound_bytes_len, 0, sizeof(ctx->bound_bytes_len));
}

bool vk_cmd_record_compute(vk_commit_ctx_t *ctx,
                           const struct kmtl_cmd_hdr *hdr,
                           const uint8_t *rec) {
  worker_t *w = ctx->w;
  const struct kmtl_req_hdr *req = ctx->req;
  vk_cmd_slot_t *slot = ctx->slot;
  VkCommandBuffer cmd_buf = ctx->cmd_buf;

  switch (hdr->op) {
  case KMTL_CMD_BEGIN_COMPUTE:
    ctx->cur_enc_id++;
    ctx->in_comp_concurrent = (hdr->flags == 1u);
    ctx->cur_pso_idx = -1;
    memset(&ctx->comp, 0, sizeof(ctx->comp));
    comp_enc_mark_all_dirty(&ctx->comp);
    for (uint32_t s = 0; s < KMTL_MAX_BUFFER_SLOTS; s++) {
      ctx->bound_buf_idx[s] = -1;
      ctx->comp_accel_idx[s] = -1;
    }
    for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_TEXTURES; i++) ctx->comp_tex_idx[i] = -1;
    for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_SAMPLERS; i++) ctx->comp_samp_idx[i] = -1;
    memset(ctx->bound_off, 0, sizeof(ctx->bound_off));
    memset(ctx->bound_is_bytes, 0, sizeof(ctx->bound_is_bytes));
    ctx->bound_is_bytes_mask = 0u;
    ctx->bound_bytes_unstaged_mask = 0u;
    ctx->bound_bytes_written_mask = 0u;
    ctx->bound_bytes_cached_mask = 0u;
    ctx->bound_bytes_ro_mask = 0u;
    memset(ctx->bound_bytes_src, 0, sizeof(ctx->bound_bytes_src));
    memset(ctx->bound_bytes_len, 0, sizeof(ctx->bound_bytes_len));
    return true;

  case KMTL_CMD_BEGIN_ACCEL_STRUCT:
    ctx->cur_enc_id++;
    return true;

  case KMTL_CMD_BUILD_ACCEL_STRUCT: {
    struct kmtl_cmd_build_accel_struct c;
    memcpy(&c, rec, sizeof(c));
    ptrdiff_t dst_idx = find_accel_struct_idx(w, c.dst_as_handle, req->client_id);
    ptrdiff_t scr_idx = find_buffer_idx(w, c.scratch_buf_handle, req->client_id);
    if (dst_idx < 0 || scr_idx < 0) {
      ctx->bad = true;
      ctx->gpu_fatal = ctx->did_intermediate_flush;
      ctx->bad_reason = "missing AS or scratch buffer during record";
      return true;
    }
    vk_accel_struct_t *dst_as = &w->accel_structs[dst_idx];
    vk_buffer_t *scr_buf = &w->buffers[scr_idx];
    uint64_t scr_len = scr_buf->requested_len ? scr_buf->requested_len : scr_buf->aligned_len;

    if (dst_as->kind == KMTL_AS_KIND_BOTTOM && c.desc.kind != KMTL_AS_KIND_BOTTOM &&
        dst_as->tlas_refs > 0u) {
      ctx->bad = true;
      ctx->bad_status = KMTL_ERR_INVAL;
      ctx->gpu_fatal = ctx->did_intermediate_flush;
      ctx->bad_reason = "cannot repurpose BLAS referenced by live TLAS";
      return true;
    }

    /* For TLAS builds sourcing Metal instance descriptors from a private VRAM buffer,
     * drain/flush and read back the exact descriptor slice before emitting build barriers. */
    uint8_t *priv_inst_tmp = NULL;
    uint64_t priv_inst_len = 0ULL;
    if (c.desc.kind == KMTL_AS_KIND_TOP && c.desc.instance_count > 0u) {
      ptrdiff_t ib = find_buffer_idx(w, c.desc.instance_buf_handle, req->client_id);
      if (ib < 0) {
        ctx->bad = true;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        ctx->bad_reason = "missing TLAS instance buffer during record";
        return true;
      }
      vk_buffer_t *ibuf = &w->buffers[ib];
      if (vk_buf_needs_staging_host_access(ibuf)) {
        uint64_t ib_len = ibuf->requested_len ? ibuf->requested_len : ibuf->aligned_len;
        uint32_t min_stride = (c.desc.instance_desc_type == KMTL_AS_INST_DESC_DEFAULT)
                                  ? KMTL_AS_INST_DESC_DEFAULT_BYTES
                                  : ((c.desc.instance_desc_type == KMTL_AS_INST_DESC_USER_ID)
                                         ? KMTL_AS_INST_DESC_USER_ID_BYTES
                                         : 0u);
        uint32_t stride = c.desc.instance_stride ? c.desc.instance_stride : min_stride;
        if (min_stride == 0u || stride < min_stride ||
            (uint64_t)(c.desc.instance_count - 1u) > UINT64_MAX / (uint64_t)stride) {
          ctx->bad = true;
          ctx->gpu_fatal = ctx->did_intermediate_flush;
          ctx->bad_reason = "invalid private TLAS instance descriptor stride";
          return true;
        }
        uint64_t need = (uint64_t)(c.desc.instance_count - 1u) * (uint64_t)stride +
                        (uint64_t)min_stride;
        if (c.desc.instance_buf_offset > ib_len || need > ib_len - c.desc.instance_buf_offset ||
            need > (256ULL << 20)) {
          ctx->bad = true;
          ctx->gpu_fatal = ctx->did_intermediate_flush;
          ctx->bad_reason = "private TLAS instance descriptor range out of bounds";
          return true;
        }
        if (ibuf->inflight_write_refs > 0u) {
          if (!drain_all_inflight(w)) {
            ctx->bad = true;
            ctx->gpu_fatal = true;
            ctx->bad_reason = "private TLAS instance buffer drain failed";
            return true;
          }
          ibuf = &w->buffers[ib];
          dst_as = &w->accel_structs[dst_idx];
          scr_buf = &w->buffers[scr_idx];
        }
        if (ctx->any_gpu_cmd || ibuf->gpu_dirty) {
          if (!vk_commit_flush_chunk(ctx)) {
            ctx->bad = true;
            ctx->gpu_fatal = true;
            ctx->bad_reason = "private TLAS instance buffer pre-flush failed";
            return true;
          }
          ibuf = &w->buffers[ib];
          dst_as = &w->accel_structs[dst_idx];
          scr_buf = &w->buffers[scr_idx];
        }
        priv_inst_tmp = (uint8_t *)malloc((size_t)(need ? need : 1ULL));
        if (!priv_inst_tmp) {
          ctx->bad = true;
          ctx->bad_status = KMTL_ERR_NOMEM;
          ctx->gpu_fatal = ctx->did_intermediate_flush;
          ctx->bad_reason = "host OOM reading private TLAS instance buffer";
          return true;
        }
        bool aux_fatal = false;
        if (!vk_aux_readback_buffer_slice(w, ibuf->buffer, c.desc.instance_buf_offset,
                                          priv_inst_tmp, need, &aux_fatal)) {
          free(priv_inst_tmp);
          ctx->bad = true;
          ctx->gpu_fatal = aux_fatal || ctx->did_intermediate_flush;
          ctx->bad_reason = "GPU readback failed for private TLAS instance buffer";
          return true;
        }
        priv_inst_len = need;
      }
    }

    /* If switching acceleration structure kind (e.g. generic/BLAS <-> TLAS), detach any prior
     * VkAccelerationStructureKHR and wrapped TLAS objects onto the fence-gated slot retirement
     * queue so earlier submitted command buffers never observe synchronous destruction. */
    if (dst_as->kind != c.desc.kind) {
      if (dst_as->vk_as != VK_NULL_HANDLE) {
        if (!slot_push_deferred_as(ctx->slot, dst_as->vk_as)) {
          free(priv_inst_tmp);
          ctx->bad = true;
          ctx->bad_status = KMTL_ERR_NOMEM;
          ctx->gpu_fatal = ctx->did_intermediate_flush;
          ctx->bad_reason = "host OOM deferring old acceleration structure handle";
          return true;
        }
        dst_as->vk_as = VK_NULL_HANDLE;
        dst_as->dev_addr = 0u;
        dst_as->built = false;
      }
      if (c.desc.kind == KMTL_AS_KIND_TOP) {
        bool det_ok = true;
        if (dst_as->wrapped_tlas != VK_NULL_HANDLE) {
          det_ok = det_ok && slot_push_deferred_as(ctx->slot, dst_as->wrapped_tlas);
          if (det_ok) dst_as->wrapped_tlas = VK_NULL_HANDLE;
        }
        if (det_ok && (dst_as->wrapped_buf != VK_NULL_HANDLE || dst_as->wrapped_mem != VK_NULL_HANDLE)) {
          det_ok = slot_push_deferred_buf(ctx->slot, dst_as->wrapped_buf, dst_as->wrapped_mem);
          if (det_ok) {
            dst_as->wrapped_buf = VK_NULL_HANDLE;
            dst_as->wrapped_mem = VK_NULL_HANDLE;
          }
        }
        if (det_ok &&
            (dst_as->wrapped_inst_buf != VK_NULL_HANDLE || dst_as->wrapped_inst_mem != VK_NULL_HANDLE)) {
          det_ok = slot_push_deferred_buf(ctx->slot, dst_as->wrapped_inst_buf, dst_as->wrapped_inst_mem);
          if (det_ok) {
            dst_as->wrapped_inst_buf = VK_NULL_HANDLE;
            dst_as->wrapped_inst_mem = VK_NULL_HANDLE;
          }
        }
        if (det_ok &&
            (dst_as->wrapped_scratch_buf != VK_NULL_HANDLE ||
             dst_as->wrapped_scratch_mem != VK_NULL_HANDLE)) {
          det_ok =
              slot_push_deferred_buf(ctx->slot, dst_as->wrapped_scratch_buf, dst_as->wrapped_scratch_mem);
          if (det_ok) {
            dst_as->wrapped_scratch_buf = VK_NULL_HANDLE;
            dst_as->wrapped_scratch_mem = VK_NULL_HANDLE;
            dst_as->wrapped_scratch_cap = 0u;
          }
        }
        if (!det_ok) {
          free(priv_inst_tmp);
          ctx->bad = true;
          ctx->bad_status = KMTL_ERR_NOMEM;
          ctx->gpu_fatal = ctx->did_intermediate_flush;
          ctx->bad_reason = "host OOM deferring wrapped TLAS objects";
          return true;
        }
        dst_as->wrapped_dirty = false;
      }
    }

    vk_barrier_batch_t as_batch;
    vk_barrier_batch_init(&as_batch);
    vk_barrier_buf_access(w, cmd_buf, &as_batch, scr_buf,
                          VK_PIPELINE_STAGE_2_ACCELERATION_STRUCTURE_BUILD_BIT_KHR,
                          VK_ACCESS_2_ACCELERATION_STRUCTURE_READ_BIT_KHR |
                              VK_ACCESS_2_ACCELERATION_STRUCTURE_WRITE_BIT_KHR,
                          true, ctx->cur_enc_id, false);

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
                              VK_ACCESS_2_SHADER_READ_BIT, false, ctx->cur_enc_id, false);
        gbufs[gi].vertex_buf = w->buffers[vb].buffer;
        gbufs[gi].vertex_buf_len = w->buffers[vb].requested_len ? w->buffers[vb].requested_len
                                                                : w->buffers[vb].aligned_len;
        if (geoms[gi].index_buf_handle != 0u) {
          ptrdiff_t ib = find_buffer_idx(w, geoms[gi].index_buf_handle, req->client_id);
          vk_barrier_buf_access(w, cmd_buf, &as_batch, &w->buffers[ib],
                                VK_PIPELINE_STAGE_2_ACCELERATION_STRUCTURE_BUILD_BIT_KHR,
                                VK_ACCESS_2_SHADER_READ_BIT, false, ctx->cur_enc_id, false);
          gbufs[gi].index_buf = w->buffers[ib].buffer;
          gbufs[gi].index_buf_len = w->buffers[ib].requested_len ? w->buffers[ib].requested_len
                                                                 : w->buffers[ib].aligned_len;
        }
        if (geoms[gi].transform_buf_handle != 0u) {
          ptrdiff_t tb = find_buffer_idx(w, geoms[gi].transform_buf_handle, req->client_id);
          vk_barrier_buf_access(w, cmd_buf, &as_batch, &w->buffers[tb],
                                VK_PIPELINE_STAGE_2_ACCELERATION_STRUCTURE_BUILD_BIT_KHR,
                                VK_ACCESS_2_SHADER_READ_BIT, false, ctx->cur_enc_id, false);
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
        ctx->bad = true;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        ctx->bad_reason = "vkCmdBuildAccelerationStructuresKHR (BLAS) failed";
        return true;
      }
      if (dst_as->tlas_blas_cnt > 0u) {
        if (!slot_push_tlas_blas_undo(ctx->slot, (size_t)dst_idx, dst_as->tlas_blas_idx,
                                      dst_as->tlas_blas_cnt)) {
          ctx->bad = true;
          ctx->bad_status = KMTL_ERR_NOMEM;
          ctx->gpu_fatal = ctx->did_intermediate_flush;
          ctx->bad_reason = "host OOM deferring replaced TLAS BLAS references";
          return true;
        }
        dst_as->tlas_blas_idx = NULL;
        dst_as->tlas_blas_cnt = 0u;
      }
    } else {
      struct kmtl_accel_build_desc desc_local = c.desc;
      const uint8_t *inst_ptr = NULL;
      uint64_t inst_len = 0u;
      if (c.desc.instance_count > 0u) {
        if (priv_inst_tmp) {
          inst_ptr = priv_inst_tmp;
          inst_len = priv_inst_len;
          desc_local.instance_buf_offset = 0ULL;
        } else {
          ptrdiff_t ib = find_buffer_idx(w, c.desc.instance_buf_handle, req->client_id);
          vk_barrier_buf_access(w, cmd_buf, &as_batch, &w->buffers[ib],
                                VK_PIPELINE_STAGE_2_ACCELERATION_STRUCTURE_BUILD_BIT_KHR,
                                VK_ACCESS_2_SHADER_READ_BIT, false, ctx->cur_enc_id, false);
          inst_ptr = buf_cpu_read_ptr(w, &w->buffers[ib]);
          inst_len = w->buffers[ib].requested_len ? w->buffers[ib].requested_len
                                                  : w->buffers[ib].aligned_len;
        }
      }
      vk_barrier_batch_flush(w, cmd_buf, &as_batch);
      VkDeviceAddress blas_addrs[KMTL_MAX_AS_BLAS_REFS];
      size_t uniq_blas_idx[KMTL_MAX_AS_BLAS_REFS];
      uint32_t uniq_blas_cnt = 0u;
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
        bool seen = false;
        for (uint32_t ui = 0u; ui < uniq_blas_cnt; ui++) {
          if (uniq_blas_idx[ui] == (size_t)bidx) {
            seen = true;
            break;
          }
        }
        if (!seen) uniq_blas_idx[uniq_blas_cnt++] = (size_t)bidx;
      }
      size_t *new_blas_refs = NULL;
      if (blas_ok && uniq_blas_cnt > 0u) {
        new_blas_refs = (size_t *)malloc((size_t)uniq_blas_cnt * sizeof(*new_blas_refs));
        if (!new_blas_refs) {
          blas_ok = false;
        } else {
          memcpy(new_blas_refs, uniq_blas_idx, (size_t)uniq_blas_cnt * sizeof(*new_blas_refs));
        }
      }
      /* Detach any prior TLAS instance buffer into fence-gated deferred destroy before rebuild. */
      if (blas_ok && (dst_as->inst_buf != VK_NULL_HANDLE || dst_as->inst_mem != VK_NULL_HANDLE)) {
        if (dst_as->inst_mapped && dst_as->inst_mem != VK_NULL_HANDLE) {
          vkUnmapMemory(w->device, dst_as->inst_mem);
          dst_as->inst_mapped = NULL;
        }
        if (slot_push_deferred_buf(ctx->slot, dst_as->inst_buf, dst_as->inst_mem)) {
          dst_as->inst_buf = VK_NULL_HANDLE;
          dst_as->inst_mem = VK_NULL_HANDLE;
          dst_as->inst_mapped = NULL;
          dst_as->inst_cap = 0u;
        } else {
          blas_ok = false;
        }
      }
      bool tlas_ok =
          blas_ok &&
          vk_rt_record_build_tlas(w->device, &w->mem_props, &w->rt_fn, &w->rt_limits, cmd_buf,
                                  w->has_sync2, w->pfn_cmd_pipeline_barrier2, dst_as,
                                  scr_buf->buffer, c.scratch_buf_offset, scr_len,
                                  &desc_local, inst_ptr, inst_len, blas_addrs, c.desc.blas_count);
      free(priv_inst_tmp);
      if (!tlas_ok) {
        free(new_blas_refs);
        ctx->bad = true;
        ctx->gpu_fatal = ctx->did_intermediate_flush;
        ctx->bad_reason = "vkCmdBuildAccelerationStructuresKHR (TLAS) failed";
        return true;
      }
      /* Defer prior BLAS ref drops until GPU completion and keep undo entry for rollback. */
      if (dst_as->tlas_blas_cnt > 0u || uniq_blas_cnt > 0u) {
        if (!slot_push_tlas_blas_undo(ctx->slot, (size_t)dst_idx, dst_as->tlas_blas_idx,
                                      dst_as->tlas_blas_cnt)) {
          free(new_blas_refs);
          ctx->bad = true;
          ctx->bad_status = KMTL_ERR_NOMEM;
          ctx->gpu_fatal = ctx->did_intermediate_flush;
          ctx->bad_reason = "host OOM deferring replaced TLAS BLAS references";
          return true;
        }
      }
      for (uint32_t ui = 0u; ui < uniq_blas_cnt; ui++) {
        w->accel_structs[new_blas_refs[ui]].tlas_refs++;
      }
      dst_as->tlas_blas_idx = new_blas_refs;
      dst_as->tlas_blas_cnt = uniq_blas_cnt;
    }
    ctx->any_gpu_cmd = true;
    return true;
  }

  case KMTL_CMD_SET_COMPUTE_ACCEL_STRUCT: {
    struct kmtl_cmd_set_accel_struct c;
    memcpy(&c, rec, sizeof(c));
    if (c.index < KMTL_MAX_BUFFER_SLOTS) {
      ptrdiff_t nidx = c.as_handle ? find_accel_struct_idx(w, c.as_handle, req->client_id) : -1;
      if (ctx->comp_accel_idx[c.index] != nidx) {
        ctx->comp_accel_idx[c.index] = nidx;
        ctx->comp.dirty_accel_mask |= (1u << c.index);
      }
    }
    return true;
  }

  case KMTL_CMD_SET_PIPELINE: {
    struct kmtl_cmd_set_pipeline c;
    memcpy(&c, rec, sizeof(c));
    ctx->cur_pso_idx = find_pipeline_idx(w, c.pso_handle, req->client_id);
    return true;
  }

  case KMTL_CMD_SET_BUFFER: {
    struct kmtl_cmd_set_buffer c;
    memcpy(&c, rec, sizeof(c));
    ptrdiff_t nidx = (c.buf_handle == 0) ? -1 : find_buffer_idx(w, c.buf_handle, req->client_id);
    uint64_t noff = (c.buf_handle == 0) ? 0ULL : c.offset;
    if (ctx->bound_is_bytes[c.index] || ctx->bound_buf_idx[c.index] != nidx ||
        ctx->bound_off[c.index] != noff) {
      ctx->comp.dirty_buf_mask |= (1u << c.index);
    }
    ctx->bound_is_bytes[c.index] = false;
    ctx->bound_is_bytes_mask &= ~(1u << c.index);
    ctx->bound_bytes_unstaged_mask &= ~(1u << c.index);
    ctx->bound_bytes_written_mask &= ~(1u << c.index);
    ctx->bound_bytes_cached_mask &= ~(1u << c.index);
    ctx->bound_bytes_ro_mask &= ~(1u << c.index);
    ctx->bound_bytes_src[c.index] = NULL;
    ctx->bound_bytes_len[c.index] = 0;
    ctx->bound_buf_idx[c.index] = nidx;
    ctx->bound_off[c.index] = noff;
    if (c.index < 16u) {
      uint32_t new_tag = (nidx >= 0) ? (uint32_t)w->buffers[nidx].handle : 0u;
      uint32_t new_off = (nidx >= 0) ? (uint32_t)noff : 0u;
      if (ctx->comp.ptr_pc[c.index] != new_tag || ctx->comp.ptr_pc[16u + c.index] != new_off) {
        ctx->comp.ptr_pc[c.index] = new_tag;
        ctx->comp.ptr_pc[16u + c.index] = new_off;
        ctx->comp.ptr_pc_dirty = true;
      }
    }
    return true;
  }

  case KMTL_CMD_SET_BUFFER_OFFSET: {
    struct kmtl_cmd_set_buffer_offset c;
    memcpy(&c, rec, sizeof(c));
    if (ctx->bound_off[c.index] != c.offset) {
      ctx->bound_off[c.index] = c.offset;
      ctx->comp.dirty_buf_mask |= (1u << c.index);
      if (c.index < 16u && !ctx->bound_is_bytes[c.index] && ctx->bound_buf_idx[c.index] >= 0) {
        uint32_t new_off = (uint32_t)c.offset;
        if (ctx->comp.ptr_pc[16u + c.index] != new_off) {
          ctx->comp.ptr_pc[16u + c.index] = new_off;
          ctx->comp.ptr_pc_dirty = true;
        }
      }
    }
    return true;
  }

  case KMTL_CMD_SET_BYTES: {
    struct kmtl_cmd_set_bytes c;
    memcpy(&c, rec, sizeof(c));
    const uint8_t *src = rec + sizeof(c);
    uint32_t sbit = 1u << c.index;
    if (ctx->bound_is_bytes[c.index] && (ctx->bound_bytes_written_mask & sbit) == 0u &&
        ctx->bound_bytes_len[c.index] == c.length &&
        ctx->bound_bytes_src[c.index] != NULL &&
        (c.length == 0u || memcmp(ctx->bound_bytes_src[c.index], src, c.length) == 0)) {
      return true;
    }
    ctx->bound_buf_idx[c.index] = -1;
    ctx->bound_is_bytes[c.index] = true;
    ctx->bound_is_bytes_mask |= sbit;
    ctx->bound_bytes_unstaged_mask |= sbit;
    ctx->bound_bytes_written_mask &= ~sbit;
    ctx->bound_bytes_cached_mask &= ~sbit;
    ctx->bound_bytes_ro_mask &= ~sbit;
    ctx->bound_bytes_src[c.index] = src;
    ctx->bound_bytes_off[c.index] = 0ULL;
    ctx->bound_bytes_len[c.index] = c.length;
    ctx->comp.dirty_buf_mask |= sbit;
    if (c.index < 16u) {
      uint32_t new_tag = KMTL_PTR_TAG_BYTES | c.index;
      if (ctx->comp.ptr_pc[c.index] != new_tag || ctx->comp.ptr_pc[16u + c.index] != 0u) {
        ctx->comp.ptr_pc[c.index] = new_tag;
        ctx->comp.ptr_pc[16u + c.index] = 0u;
        ctx->comp.ptr_pc_dirty = true;
      }
    }
    return true;
  }

  case KMTL_CMD_SET_TG_MEM: {
    struct kmtl_cmd_set_tg_mem c;
    memcpy(&c, rec, sizeof(c));
    if (c.index < KMTL_MAX_TG_MEM_SLOTS) {
      ctx->comp.tg_mem_bytes[c.index] = c.length;
    }
    return true;
  }

  case KMTL_CMD_SET_COMPUTE_TEXTURE: {
    struct kmtl_cmd_set_texture c;
    memcpy(&c, rec, sizeof(c));
    if (c.index < KMTL_VK_MAX_GFX_TEXTURES) {
      ptrdiff_t nidx = c.tex_handle ? find_texture_idx(w, c.tex_handle, req->client_id) : -1;
      if (ctx->comp_tex_idx[c.index] != nidx) {
        ctx->comp_tex_idx[c.index] = nidx;
        ctx->comp.dirty_tex_mask |= (1u << c.index);
      }
    }
    return true;
  }

  case KMTL_CMD_SET_COMPUTE_SAMPLER: {
    struct kmtl_cmd_set_sampler c;
    memcpy(&c, rec, sizeof(c));
    if (c.index < KMTL_VK_MAX_GFX_SAMPLERS) {
      ptrdiff_t nidx = c.sampler_handle ? find_sampler_idx(w, c.sampler_handle, req->client_id) : -1;
      if (ctx->comp_samp_idx[c.index] != nidx) {
        ctx->comp_samp_idx[c.index] = nidx;
        ctx->comp.dirty_samp_mask |= (1u << c.index);
      }
    }
    return true;
  }

  case KMTL_CMD_DISPATCH_THREADGROUPS:
  case KMTL_CMD_DISPATCH_THREADS: {
    vk_pipeline_t *cur_pso = &w->pipelines[ctx->cur_pso_idx];
    struct kmtl_cmd_dispatch c;
    memcpy(&c, rec, sizeof(c));
    uint64_t ngx = c.gx, ngy = c.gy, ngz = c.gz;
    if (hdr->op == KMTL_CMD_DISPATCH_THREADS) {
      ngx = (c.gx + c.tx - 1) / c.tx;
      ngy = (c.gy + c.ty - 1) / c.ty;
      ngz = (c.gz + c.tz - 1) / c.tz;
    }
    uint64_t disp_wgs = ngx;
    if (ngy > 0 && disp_wgs <= UINT64_MAX / ngy) disp_wgs *= ngy;
    else disp_wgs = UINT64_MAX;
    if (ngz > 0 && disp_wgs <= UINT64_MAX / ngz) disp_wgs *= ngz;
    else disp_wgs = UINT64_MAX;
    bool split_disp = (w->max_chunk_dispatches > 0 && ctx->chunk_dispatches >= w->max_chunk_dispatches);
    bool split_wg = (w->max_chunk_workgroups > 0 &&
                     (ctx->chunk_workgroups >= w->max_chunk_workgroups ||
                      (disp_wgs <= w->max_chunk_workgroups &&
                       ctx->chunk_workgroups > w->max_chunk_workgroups - disp_wgs)));
    if (ctx->any_gpu_cmd && (split_disp || split_wg)) {
      if (!vk_commit_flush_chunk_async(ctx)) {
        ctx->bad = true;
        ctx->gpu_fatal = true;
        ctx->bad_reason = "intermediate command buffer chunk flush failed";
        return true;
      }
      slot = ctx->slot;
      cmd_buf = ctx->cmd_buf;
    }
    if (!ensure_compute_set_bytes_staged(ctx, cur_pso)) {
      return true;
    }
    slot = ctx->slot;
    cmd_buf = ctx->cmd_buf;
    VkPipeline pipe = get_or_create_vk_pipeline(w, slot, cur_pso, (uint32_t)c.tx, (uint32_t)c.ty,
                                                (uint32_t)c.tz, ctx->comp_tex_idx,
                                                ctx->comp.tg_mem_bytes);
    if (!pipe) {
      ctx->bad = true;
      ctx->gpu_fatal = ctx->did_intermediate_flush;
      ctx->bad_reason = "vkCreateComputePipelines failed";
      return true;
    }

    if (!sync_compute_dispatch_resources(w, slot, cmd_buf, cur_pso, ctx->bound_buf_idx,
                                         ctx->bound_is_bytes, ctx->comp_tex_idx, -1,
                                         ctx->cur_enc_id, ctx->in_comp_concurrent)) {
      ctx->bad = true;
      ctx->gpu_fatal = ctx->did_intermediate_flush || w->aux_gpu_fault;
      ctx->bad_reason = "deferred texture clear failed before compute dispatch";
      return true;
    }

    if (!record_compute_dispatch_bindings(ctx, cur_pso, pipe)) {
      return true;
    }
    vkCmdDispatch(cmd_buf, (uint32_t)ngx, (uint32_t)ngy, (uint32_t)ngz);
    ctx->bound_bytes_written_mask |= (pso_compute_writable_buf_mask(cur_pso) & ctx->bound_is_bytes_mask);
    w->stats.compute_dispatches++;
    ctx->chunk_dispatches++;
    if (disp_wgs <= UINT64_MAX - ctx->chunk_workgroups) ctx->chunk_workgroups += disp_wgs;
    else ctx->chunk_workgroups = UINT64_MAX;
    ctx->any_gpu_cmd = true;
    return true;
  }

  case KMTL_CMD_DISPATCH_INDIRECT: {
    bool split_disp = (w->max_chunk_dispatches > 0 && ctx->chunk_dispatches >= w->max_chunk_dispatches);
    bool split_wg = (w->max_chunk_workgroups > 0 && ctx->chunk_workgroups >= w->max_chunk_workgroups);
    if (ctx->any_gpu_cmd && (split_disp || split_wg)) {
      if (!vk_commit_flush_chunk_async(ctx)) {
        ctx->bad = true;
        ctx->gpu_fatal = true;
        ctx->bad_reason = "intermediate command buffer chunk flush failed";
        return true;
      }
      slot = ctx->slot;
      cmd_buf = ctx->cmd_buf;
    }
    vk_pipeline_t *cur_pso = &w->pipelines[ctx->cur_pso_idx];
    if (!ensure_compute_set_bytes_staged(ctx, cur_pso)) {
      return true;
    }
    slot = ctx->slot;
    cmd_buf = ctx->cmd_buf;
    struct kmtl_cmd_dispatch_indirect c;
    memcpy(&c, rec, sizeof(c));
    ptrdiff_t ibidx = find_buffer_idx(w, c.buf_handle, req->client_id);
    VkPipeline pipe = get_or_create_vk_pipeline(w, slot, cur_pso, (uint32_t)c.tx, (uint32_t)c.ty,
                                                (uint32_t)c.tz, ctx->comp_tex_idx,
                                                ctx->comp.tg_mem_bytes);
    if (!pipe) {
      ctx->bad = true;
      ctx->gpu_fatal = ctx->did_intermediate_flush;
      ctx->bad_reason = "vkCreateComputePipelines failed";
      return true;
    }
    if (!sync_compute_dispatch_resources(w, slot, cmd_buf, cur_pso, ctx->bound_buf_idx,
                                         ctx->bound_is_bytes, ctx->comp_tex_idx, ibidx,
                                         ctx->cur_enc_id, ctx->in_comp_concurrent)) {
      ctx->bad = true;
      ctx->gpu_fatal = ctx->did_intermediate_flush || w->aux_gpu_fault;
      ctx->bad_reason = "deferred texture clear failed before indirect compute dispatch";
      return true;
    }
    if (!record_compute_dispatch_bindings(ctx, cur_pso, pipe)) {
      return true;
    }
    vkCmdDispatchIndirect(cmd_buf, w->buffers[ibidx].buffer, c.offset);
    ctx->bound_bytes_written_mask |= (pso_compute_writable_buf_mask(cur_pso) & ctx->bound_is_bytes_mask);
    w->stats.compute_dispatches++;
    ctx->chunk_dispatches++;
    if (KMTL_INDIRECT_WG_ESTIMATE <= UINT64_MAX - ctx->chunk_workgroups) {
      ctx->chunk_workgroups += KMTL_INDIRECT_WG_ESTIMATE;
    } else {
      ctx->chunk_workgroups = UINT64_MAX;
    }
    ctx->any_gpu_cmd = true;
    return true;
  }

  case KMTL_CMD_MEMORY_BARRIER:
    /* Advance encoder epoch so subsequent concurrent dispatches sync any reused resources. */
    ctx->cur_enc_id++;
    return true;

  default:
    return false;
  }
}
