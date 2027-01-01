/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_commit_internal.h"

bool vk_commit_record_priv_clears(worker_t *w, VkCommandBuffer cmd_buf, vk_cmd_slot_t *slot) {
  bool did_priv_clear = false;
  for (size_t i = 0; i < slot->n_touched; i++) {
    vk_buffer_t *b = &w->buffers[slot->touched_idx[i]];
    if (b->active && b->is_private && b->needs_clear) {
      vkCmdFillBuffer(cmd_buf, b->buffer, 0, b->aligned_len, 0u);
      slot->touched_written[i] = true;
      if (w->has_sync2 && w->pfn_cmd_pipeline_barrier2) {
        vk_sync_state_record_transfer_write(w, b);
      }
      did_priv_clear = true;
    }
  }
  if (did_priv_clear && !(w->has_sync2 && w->pfn_cmd_pipeline_barrier2)) {
    VkMemoryBarrier mb = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
        .dstAccessMask = VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT,
    };
    vkCmdPipelineBarrier(cmd_buf, VK_PIPELINE_STAGE_TRANSFER_BIT,
                         VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, 0, 1, &mb, 0, NULL, 0, NULL);
  }
  return did_priv_clear;
}

uint32_t vk_commit_collect_host_read_barriers(const worker_t *w,
                                              const vk_cmd_slot_t *slot,
                                              size_t *io_cursor,
                                              vk_barrier_batch_t *b) {
  if (!w || !slot || !io_cursor || !b) return 0u;
  uint32_t added = 0u;
  size_t i = *io_cursor;
  for (; i < slot->n_touched && b->n_buf < KMTL_BARRIER_BATCH_CAP; i++) {
    if (!slot->touched_written[i]) continue;
    size_t bidx = slot->touched_idx[i];
    if (bidx >= w->buffers_cap) continue;
    const vk_buffer_t *buf = &w->buffers[bidx];
    if (!buf->active || buf->buffer == VK_NULL_HANDLE) continue;
    if (buf->backing != KMTL_BACKING_PRIVATE_VRAM || buf->mapped == NULL) continue;
    VkPipelineStageFlags2 src_stage = VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT;
    VkAccessFlags2 src_access = VK_ACCESS_2_MEMORY_WRITE_BIT;
    if (buf->sync.epoch == w->sync_epoch) {
      VkPipelineStageFlags2 ws = buf->sync.prev_write_stage | buf->sync.write_stage;
      VkAccessFlags2 wa = buf->sync.prev_write_access | buf->sync.write_access;
      if (ws != 0ULL && wa != 0ULL) {
        src_stage = ws;
        src_access = wa;
      }
    }
    b->buf[b->n_buf++] = (VkBufferMemoryBarrier2){
        .sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER_2,
        .srcStageMask = src_stage,
        .srcAccessMask = src_access,
        .dstStageMask = VK_PIPELINE_STAGE_2_HOST_BIT,
        .dstAccessMask = VK_ACCESS_2_HOST_READ_BIT,
        .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .buffer = buf->buffer,
        .offset = 0ULL,
        .size = VK_WHOLE_SIZE,
    };
    added++;
  }
  *io_cursor = i;
  return added;
}

static void vk_commit_emit_host_read_barriers(const worker_t *w,
                                              VkCommandBuffer cb,
                                              const vk_cmd_slot_t *slot) {
  size_t cursor = 0u;
  vk_barrier_batch_t hb;
  vk_barrier_batch_init(&hb);
  while (vk_commit_collect_host_read_barriers(w, slot, &cursor, &hb) > 0u) {
    if (w->has_sync2 && w->pfn_cmd_pipeline_barrier2) {
      vk_barrier_batch_flush(w, cb, &hb);
    } else {
      VkMemoryBarrier mb = {
          .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
          .srcAccessMask = VK_ACCESS_MEMORY_WRITE_BIT,
          .dstAccessMask = VK_ACCESS_HOST_READ_BIT,
      };
      vkCmdPipelineBarrier(cb, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                           VK_PIPELINE_STAGE_HOST_BIT, 0, 1u, &mb, 0u, NULL, 0u, NULL);
      hb.n_buf = 0u;
      break;
    }
  }
}

bool vk_commit_flush_chunk(vk_commit_ctx_t *ctx) {
  worker_t *w = ctx->w;
  vk_cmd_slot_t *slot = ctx->slot;
  VkCommandBuffer cmd_buf = ctx->cmd_buf;

  vk_commit_emit_host_read_barriers(w, cmd_buf, slot);
  w->recording_cb = false;
  if (vkEndCommandBuffer(cmd_buf) != VK_SUCCESS) return false;
  if (!ctx->did_intermediate_flush) ctx->first_submit_ns = monotonic_ns();
  vkResetFences(w->device, 1, &slot->fence);
  VkSubmitInfo si = {
      .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
      .commandBufferCount = 1,
      .pCommandBuffers = &cmd_buf,
  };
  if (vkQueueSubmit(w->queue, 1, &si, slot->fence) != VK_SUCCESS) return false;
  w->stats.queue_submits++;
  w->stats.chunk_flushes++;
  ctx->submitted_pending = true;
  if (vkWaitForFences(w->device, 1, &slot->fence, VK_TRUE, worker_fence_timeout_ns(w)) != VK_SUCCESS) {
    return false;
  }
  ctx->submitted_pending = false;
  for (size_t i = 0; i < slot->n_touched; i++) {
    vk_buffer_t *b = &w->buffers[slot->touched_idx[i]];
    if (b->active && b->needs_clear) b->needs_clear = false;
    if (b->active && slot->touched_written[i]) {
      vk_buf_bump_write_gen(b);
      if (vk_buf_is_guest_dmabuf(b)) b->dmabuf_sync_st.gpu_written = true;
    }
  }

  /* Retire any earlier FIFO slots that completed ahead of this chunk before freeing deferred objects.
   * Keep recording_cb set across poll_retire_completed so retiring earlier chunk parts defer
   * DMA_BUF_SYNC_START|RW until the final chunk and deferred CB draining cannot re-enter mid-CB. */
  if (w->slots_in_flight > 0) {
    bool prev_rec = w->recording_cb;
    w->recording_cb = true;
    bool ok = poll_retire_completed(w);
    w->recording_cb = prev_rec;
    if (!ok) return false;
  }

  /* Chunk fence already signaled on GPU: release chunk replaced TLAS->BLAS refs now so a later
   * chunk failure cannot roll back already-executed TLAS rebuilds. */
  slot_release_deferred_tlas_blas_refs(w, slot);

  if (w->slots_in_flight == 0) {
    slot_destroy_deferred(w, slot);
    worker_bump_sync_epoch(w);
  }

  slot_prepare_staging_for_client(w, slot, ctx->req->client_id);
  slot_reset_desc_pools(w, slot);
  vkResetCommandBuffer(cmd_buf, 0);
  VkCommandBufferBeginInfo cbbi = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
      .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
  };
  if (vkBeginCommandBuffer(cmd_buf, &cbbi) != VK_SUCCESS) return false;
  w->recording_cb = true;
  w->cb_record_gen++;
  comp_hw_invalidate(&ctx->comp_hw);
  comp_enc_mark_all_dirty(&ctx->comp);

  ctx->chunk_dispatches = 0;
  ctx->chunk_workgroups = 0;
  ctx->any_gpu_cmd = false;
  ctx->did_intermediate_flush = true;
  ctx->use_ts = false;
  (void)slot_snapshot_tex_layouts(w, slot);
  ctx->staging_cursor = 0ULL;
  slot->ro_const_half_mask = 0u;
  kido_vk_align_cache_reset(&slot->align_cache);
  sb_cache_reset(&ctx->sb_cache);
  ctx->bound_bytes_unstaged_mask = ctx->bound_is_bytes_mask;
  ctx->bound_bytes_written_mask = 0u;
  ctx->bound_bytes_cached_mask = 0u;
  ctx->bound_bytes_ro_mask = 0u;
  return true;
}

static bool slot_copy_tracking(const vk_cmd_slot_t *src, vk_cmd_slot_t *dst) {
  slot_clear_tracking(dst);
  for (size_t i = 0u; i < src->n_touched; i++) {
    if (!slot_push_touched_buf(dst, src->touched_idx[i], src->touched_written[i], NULL)) return false;
  }
  for (size_t i = 0u; i < src->n_used_psos; i++) {
    if (!slot_push_size(&dst->used_pso_idx, &dst->n_used_psos, &dst->cap_used_psos,
                        src->used_pso_idx[i])) return false;
  }
  for (size_t i = 0u; i < src->n_used_texs; i++) {
    if (!slot_push_size(&dst->used_tex_idx, &dst->n_used_texs, &dst->cap_used_texs,
                        src->used_tex_idx[i])) return false;
  }
  for (size_t i = 0u; i < src->n_used_samps; i++) {
    if (!slot_push_size(&dst->used_samp_idx, &dst->n_used_samps, &dst->cap_used_samps,
                        src->used_samp_idx[i])) return false;
  }
  for (size_t i = 0u; i < src->n_used_ds; i++) {
    if (!slot_push_size(&dst->used_ds_idx, &dst->n_used_ds, &dst->cap_used_ds,
                        src->used_ds_idx[i])) return false;
  }
  for (size_t i = 0u; i < src->n_used_rpsos; i++) {
    if (!slot_push_size(&dst->used_rpso_idx, &dst->n_used_rpsos, &dst->cap_used_rpsos,
                        src->used_rpso_idx[i])) return false;
  }
  for (size_t i = 0u; i < src->n_used_as; i++) {
    if (!slot_push_size(&dst->used_as_idx, &dst->n_used_as, &dst->cap_used_as,
                        src->used_as_idx[i])) return false;
  }
  return true;
}

bool vk_commit_flush_chunk_async(vk_commit_ctx_t *ctx) {
  worker_t *w = ctx->w;
  vk_cmd_slot_t *slot = ctx->slot;
  VkCommandBuffer cmd_buf = ctx->cmd_buf;

  /* Keep presentation state on the final slot via synchronous split. */
  if (slot->has_present) {
    return vk_commit_flush_chunk(ctx);
  }

  /* Opportunistically reclaim completed slots so multi-slot async pipeline stays fed. */
  if (w->slots_in_flight > 0u) {
    bool prev_rec = w->recording_cb;
    w->recording_cb = true;
    bool ok = poll_retire_completed(w);
    w->recording_cb = prev_rec;
    if (!ok) return false;
  }

  bool can_async = (w->max_inflight_cmds == 0u || w->slots_in_flight + 1u < w->max_inflight_cmds) &&
                   inflight_reserve(w, w->slots_in_flight + 1u);
  vk_cmd_slot_t *next_slot = can_async ? cmd_slot_acquire_for_client(w, ctx->req->client_id) : NULL;
  if (!next_slot) {
    return vk_commit_flush_chunk(ctx);
  }
  if (!slot_copy_tracking(slot, next_slot)) {
    cmd_slot_release_idle(w, next_slot);
    return vk_commit_flush_chunk(ctx);
  }

  vk_commit_emit_host_read_barriers(w, cmd_buf, slot);
  w->recording_cb = false;
  if (vkEndCommandBuffer(cmd_buf) != VK_SUCCESS) {
    cmd_slot_release_idle(w, next_slot);
    return false;
  }
  uint64_t now_ns = monotonic_ns();
  if (!ctx->did_intermediate_flush) ctx->first_submit_ns = now_ns;
  vkResetFences(w->device, 1, &slot->fence);
  VkSubmitInfo si = {
      .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
      .commandBufferCount = 1,
      .pCommandBuffers = &cmd_buf,
  };
  if (vkQueueSubmit(w->queue, 1, &si, slot->fence) != VK_SUCCESS) {
    cmd_slot_release_idle(w, next_slot);
    return false;
  }
  slot_export_sync_fd(w, slot);
  w->stats.queue_submits++;
  w->stats.chunk_flushes++;
  w->last_submit_ns = now_ns;

  for (size_t i = 0u; i < slot->n_touched; i++) {
    vk_buffer_t *b = &w->buffers[slot->touched_idx[i]];
    if (b->active && b->needs_clear) b->needs_clear = false;
    if (b->active && slot->touched_written[i]) {
      vk_buf_bump_write_gen(b);
      if (vk_buf_is_guest_dmabuf(b)) b->dmabuf_sync_st.gpu_written = true;
    }
  }

  /* Pin resources on the submitted chunk slot and push onto inflight FIFO without waiting. */
  slot->in_flight = true;
  slot->is_chunk_part = true;
  slot->has_gpu_cmd = true;
  slot->had_timestamps = false;
  slot->queue_handle = ctx->queue_handle;
  slot->client_id = ctx->req->client_id;
  slot->queue_seq = ctx->queue_seq;
  slot->submit_ns = now_ns;
  for (size_t i = 0u; i < slot->n_touched; i++) {
    size_t bidx = slot->touched_idx[i];
    w->buffers[bidx].inflight_refs++;
    if (slot->touched_written[i]) w->buffers[bidx].inflight_write_refs++;
  }
  for (size_t i = 0u; i < slot->n_used_psos; i++) w->pipelines[slot->used_pso_idx[i]].inflight_refs++;
  for (size_t i = 0u; i < slot->n_used_texs; i++) slot_pin_tex_backing(w, slot->used_tex_idx[i]);
  for (size_t i = 0u; i < slot->n_used_samps; i++) w->samplers[slot->used_samp_idx[i]].inflight_refs++;
  for (size_t i = 0u; i < slot->n_used_ds; i++) w->depth_stencils[slot->used_ds_idx[i]].inflight_refs++;
  for (size_t i = 0u; i < slot->n_used_rpsos; i++) w->render_pipelines[slot->used_rpso_idx[i]].inflight_refs++;
  for (size_t i = 0u; i < slot->n_used_as; i++) w->accel_structs[slot->used_as_idx[i]].inflight_refs++;
  if (slot->ro_const_half_mask != 0u) {
    vk_client_t *rcl = find_client(w, ctx->req->client_id);
    if (rcl) {
      if (slot->ro_const_half_mask & 1u) rcl->ro_const.half_inflight[0]++;
      if (slot->ro_const_half_mask & 2u) rcl->ro_const.half_inflight[1]++;
    }
  }
  inflight_push(w, slot);

  /* Switch recording context to next_slot immediately while the GPU executes slot. */
  ctx->slot = next_slot;
  ctx->cmd_buf = next_slot->cmd_buf;
  next_slot->ro_const_half_mask = 0u;
  slot_prepare_staging_for_client(w, next_slot, ctx->req->client_id);
  slot_reset_desc_pools(w, next_slot);
  vkResetCommandBuffer(next_slot->cmd_buf, 0);
  VkCommandBufferBeginInfo cbbi = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
      .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
  };
  if (vkBeginCommandBuffer(next_slot->cmd_buf, &cbbi) != VK_SUCCESS) return false;
  w->recording_cb = true;
  w->cb_record_gen++;
  comp_hw_invalidate(&ctx->comp_hw);
  comp_enc_mark_all_dirty(&ctx->comp);

  ctx->chunk_dispatches = 0u;
  ctx->chunk_workgroups = 0ULL;
  ctx->any_gpu_cmd = false;
  ctx->did_intermediate_flush = true;
  ctx->use_ts = false;
  ctx->staging_cursor = 0ULL;
  kido_vk_align_cache_reset(&next_slot->align_cache);
  sb_cache_reset(&ctx->sb_cache);
  ctx->bound_bytes_unstaged_mask = ctx->bound_is_bytes_mask;
  ctx->bound_bytes_written_mask = 0u;
  ctx->bound_bytes_cached_mask = 0u;
  ctx->bound_bytes_ro_mask = 0u;
  (void)slot_snapshot_tex_layouts(w, next_slot);
  return true;
}

static void fail_early_replied_queue(worker_t *w, vk_queue_t *q, uint64_t seq,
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

static int commit_dmabuf_sync_cb(int fd, uint64_t flags, void *ctx) {
  (void)ctx;
  return dmabuf_sync(fd, flags);
}

static bool vk_commit_restore_guest_dmabuf_sync(worker_t *w, vk_cmd_slot_t *slot) {
  if (!w || !slot || w->profile.dma_coherent) return true;
  bool all_ok = true;
  for (size_t i = 0; i < slot->n_touched; i++) {
    size_t bidx = slot->touched_idx[i];
    if (bidx >= w->buffers_cap) continue;
    vk_buffer_t *b = &w->buffers[bidx];
    if (!b->active || !vk_buf_is_guest_dmabuf(b)) continue;
    if (!kido_vk_dmabuf_rollback_unsubmitted(&b->dmabuf_sync_st, false, b->dmabuf_fd,
                                             vk_buf_gpu_inflight_refs(b), commit_dmabuf_sync_cb,
                                             NULL)) {
      all_ok = false;
    }
  }
  return all_ok;
}

static bool vk_commit_sync_input_buffers(vk_commit_ctx_t *ctx,
                                         bool host_preflushed,
                                         bool early_replied,
                                         uint32_t out_cap) {
  worker_t *w = ctx->w;
  vk_cmd_slot_t *slot = ctx->slot;

  /* Pass 2: Pre-submit CPU->GPU coherency sync once over all touched buffers. */
  for (size_t i = 0; i < slot->n_touched; i++) {
    size_t bidx = slot->touched_idx[i];
    vk_buffer_t *b = &w->buffers[bidx];
    if (vk_buf_is_vram(b)) continue;
    if (vk_buf_is_guest_dmabuf(b)) {
      if (!w->profile.dma_coherent) {
        bool written = slot->touched_written[i];
        kido_vk_dmabuf_drain_mode_t dmode = kido_vk_dmabuf_drain_mode(
            vk_buf_gpu_inflight_refs(b), b->inflight_write_refs, written);
        if (dmode != KIDO_VK_DMABUF_DRAIN_NONE) {
          bool drain_ok = (dmode == KIDO_VK_DMABUF_DRAIN_ALL)
                              ? drain_inflight_for_buf_any(w, bidx)
                              : drain_inflight_for_buf(w, bidx);
          if (!drain_ok) {
            (void)vk_commit_restore_guest_dmabuf_sync(w, slot);
            cmd_slot_release_idle(w, slot);
            if (!early_replied) {
              send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
            }
            return false;
          }
          b = &w->buffers[bidx];
        }
        if (!kido_vk_dmabuf_prepare_gpu(&b->dmabuf_sync_st, false, b->dmabuf_fd, written,
                                        commit_dmabuf_sync_cb, NULL)) {
          (void)vk_commit_restore_guest_dmabuf_sync(w, slot);
          cmd_slot_release_idle(w, slot);
          if (!early_replied) {
            send_err(w->sock_fd, KMTL_ERR_IO, "DMA_BUF_SYNC_END failed before commit", out_cap);
          }
          return false;
        }
      }
      continue;
    }
    if (b->is_dmabuf || b->is_host_ptr) {
      if (!w->profile.dma_coherent && !host_preflushed) {
#if defined(__aarch64__)
        if (b->inflight_write_refs > 0) {
          /* Do not race CPU cache clean/invalidate against an in-flight GPU DMA write. */
          if (!drain_all_inflight(w)) {
            cmd_slot_release_idle(w, slot);
            if (!early_replied) {
              send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
            }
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
          if (vk_buf_gpu_inflight_refs(b) > 0u) {
            if (!drain_inflight_for_buf_any(w, bidx)) {
              (void)vk_commit_restore_guest_dmabuf_sync(w, slot);
              cmd_slot_release_idle(w, slot);
              if (!early_replied) {
                send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
              }
              return false;
            }
            b = &w->buffers[slot->touched_idx[i]];
          }
          if (dmabuf_sync(b->dmabuf_fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW) != 0) {
            (void)vk_commit_restore_guest_dmabuf_sync(w, slot);
            cmd_slot_release_idle(w, slot);
            if (!early_replied) {
              send_err(w->sock_fd, KMTL_ERR_IO, "DMA_BUF_SYNC_END failed before commit", out_cap);
            }
            return false;
          }
        }
#endif
      }
    } else if (b->mapped && w->shm_base) {
      /* Staging memcpy must not race with an earlier in-flight GPU slot touching this buffer. */
      if (vk_buf_gpu_inflight_refs(b) > 0u) {
        if (!drain_inflight_for_buf_any(w, bidx)) {
          cmd_slot_release_idle(w, slot);
          if (!early_replied) {
            send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
          }
          return false;
        }
        /* Re-fetch pointer after drain (w->buffers does not realloc during drain). */
        b = &w->buffers[slot->touched_idx[i]];
      }
      memcpy(b->mapped, w->shm_base + b->shm_offset, (size_t)b->aligned_len);
      w->stats.staging_copy_bytes += b->aligned_len;
    }
  }
  return true;
}

static void vk_cmd_record_present_drawable(vk_commit_ctx_t *ctx, const uint8_t *rec) {
  worker_t *w = ctx->w;
  const struct kmtl_req_hdr *req = ctx->req;
  vk_cmd_slot_t *slot = ctx->slot;

  struct kmtl_cmd_present_drawable pc;
  memcpy(&pc, rec, sizeof(pc));
  kmtl_surface_t *surf = kmtl_surface_find(&w->surfaces, pc.surface_handle, req->client_id);
  if (!surf || ctx->rs.active || slot->has_present) {
    ctx->bad = true;
    ctx->bad_status = KMTL_ERR_INVAL;
    ctx->bad_reason = "presentDrawable invalid state";
    return;
  }
  if ((pc.flags & KMTL_PRESENT_FLAG_DISCARD) != 0u) {
    (void)kmtl_surface_discard(surf, pc.drawable_id);
    return;
  }
  uint32_t sidx = 0u;
  uint32_t sgen = 0u;
  uint64_t tex_h = 0u;
  if (!kmtl_surface_begin_present(surf, pc.drawable_id, &sidx, &tex_h, &sgen)) {
    ctx->bad = true;
    ctx->bad_status = KMTL_ERR_INVAL;
    ctx->bad_reason = "failed transitioning drawable to presenting";
    return;
  }
  vk_texture_t *tx = find_texture(w, tex_h, req->client_id);
  slot->has_present = true;
  slot->present_surface_handle = pc.surface_handle;
  slot->present_tex_handle = tex_h;
  slot->present_slot_idx = sidx;
  slot->present_slot_gen = sgen;
  slot->present_data_len = 0u;
  if (!present_texture(w, tx, ctx->cmd_buf, slot, ctx->cur_enc_id, KIDO_PRESENT_WEB,
                       &ctx->any_gpu_cmd)) {
    ctx->bad = true;
    ctx->gpu_fatal = ctx->did_intermediate_flush || w->aux_gpu_fault;
    ctx->bad_reason = "presentDrawable failed";
  }
}

static bool rpso_is_compiling(const vk_render_pipeline_t *rp) {
  return rp && rp->active && (rp->init_state == VK_PIPE_STATE_PENDING || rp->async_compile_refs > 0u);
}

static bool pso_is_compiling(const vk_pipeline_t *p) {
  return p && p->active && p->async_compile_refs > 0u;
}

static bool slot_references_compiling_rpso(const worker_t *w, const vk_cmd_slot_t *slot) {
  for (size_t i = 0; i < slot->n_used_rpsos; i++) {
    size_t ridx = slot->used_rpso_idx[i];
    if (ridx < w->render_pipelines_cap && rpso_is_compiling(&w->render_pipelines[ridx])) {
      return true;
    }
  }
  return false;
}

static bool slot_references_compiling_pso(const worker_t *w, const vk_cmd_slot_t *slot) {
  for (size_t i = 0; i < slot->n_used_psos; i++) {
    size_t pidx = slot->used_pso_idx[i];
    if (pidx < w->pipelines_cap && pso_is_compiling(&w->pipelines[pidx])) {
      return true;
    }
  }
  return false;
}

static bool deferred_cb_is_ready(const worker_t *w, const vk_deferred_cb_t *cb) {
  for (size_t i = 0; i < cb->n_used_rpsos; i++) {
    size_t ridx = cb->used_rpso_idx[i];
    if (ridx < w->render_pipelines_cap && rpso_is_compiling(&w->render_pipelines[ridx])) {
      return false;
    }
  }
  for (size_t i = 0; i < cb->n_used_psos; i++) {
    size_t pidx = cb->used_pso_idx[i];
    if (pidx < w->pipelines_cap && pso_is_compiling(&w->pipelines[pidx])) {
      return false;
    }
  }
  return true;
}

static bool deferred_cb_has_failed_rpso(const worker_t *w, const vk_deferred_cb_t *cb) {
  for (size_t i = 0; i < cb->n_used_rpsos; i++) {
    size_t ridx = cb->used_rpso_idx[i];
    if (ridx < w->render_pipelines_cap && w->render_pipelines[ridx].active &&
        w->render_pipelines[ridx].init_state == VK_PIPE_STATE_FAILED) {
      return true;
    }
  }
  return false;
}

static void deferred_cb_free_mem(vk_deferred_cb_t *cb) {
  if (!cb) return;
  free(cb->stream);
  free(cb->touched_idx);
  free(cb->touched_written);
  free(cb->used_pso_idx);
  free(cb->used_tex_idx);
  free(cb->used_samp_idx);
  free(cb->used_ds_idx);
  free(cb->used_rpso_idx);
  free(cb->used_as_idx);
  free(cb);
}

static void deferred_cb_unpin_refs(worker_t *w, vk_deferred_cb_t *cb) {
  for (size_t i = 0; i < cb->n_used_psos; i++) {
    size_t idx = cb->used_pso_idx[i];
    if (idx < w->pipelines_cap && w->pipelines[idx].active) {
      if (w->pipelines[idx].inflight_refs > 0u) w->pipelines[idx].inflight_refs--;
      if (w->pipelines[idx].inflight_refs == 0u &&
          w->pipelines[idx].async_compile_refs == 0u &&
          w->pipelines[idx].pending_destroy) {
        destroy_pipeline_slot_now(w, &w->pipelines[idx]);
      }
    }
  }
  for (size_t i = 0; i < cb->n_used_rpsos; i++) {
    size_t idx = cb->used_rpso_idx[i];
    if (idx < w->render_pipelines_cap && w->render_pipelines[idx].active) {
      if (w->render_pipelines[idx].inflight_refs > 0u) w->render_pipelines[idx].inflight_refs--;
      if (w->render_pipelines[idx].inflight_refs == 0u &&
          w->render_pipelines[idx].async_compile_refs == 0u &&
          w->render_pipelines[idx].pending_destroy) {
        destroy_render_pipeline_slot_now(w, &w->render_pipelines[idx]);
      }
    }
  }
  for (size_t i = 0; i < cb->n_used_as; i++) {
    size_t idx = cb->used_as_idx[i];
    if (idx < w->accel_structs_cap && w->accel_structs[idx].active) {
      if (w->accel_structs[idx].inflight_refs > 0u) w->accel_structs[idx].inflight_refs--;
      if (w->accel_structs[idx].inflight_refs == 0u &&
          w->accel_structs[idx].tlas_refs == 0u &&
          w->accel_structs[idx].pending_destroy) {
        destroy_accel_struct_slot_now(w, &w->accel_structs[idx]);
      }
    }
  }
  for (size_t i = 0; i < cb->n_used_ds; i++) {
    size_t idx = cb->used_ds_idx[i];
    if (idx < w->depth_stencils_cap && w->depth_stencils[idx].active) {
      if (w->depth_stencils[idx].inflight_refs > 0u) w->depth_stencils[idx].inflight_refs--;
      if (w->depth_stencils[idx].inflight_refs == 0u && w->depth_stencils[idx].pending_destroy) {
        destroy_depth_stencil_slot_now(&w->depth_stencils[idx]);
      }
    }
  }
  for (size_t i = 0; i < cb->n_used_samps; i++) {
    size_t idx = cb->used_samp_idx[i];
    if (idx < w->samplers_cap && w->samplers[idx].active) {
      if (w->samplers[idx].inflight_refs > 0u) w->samplers[idx].inflight_refs--;
      if (w->samplers[idx].inflight_refs == 0u && w->samplers[idx].pending_destroy) {
        destroy_sampler_slot_now(w, &w->samplers[idx]);
      }
    }
  }
  for (size_t i = 0; i < cb->n_used_texs; i++) {
    size_t idx = cb->used_tex_idx[i];
    if (idx < w->textures_cap && w->textures[idx].active) {
      if (w->textures[idx].inflight_refs > 0u) w->textures[idx].inflight_refs--;
      if (w->textures[idx].inflight_refs == 0u && w->textures[idx].pending_destroy) {
        destroy_texture_slot_now(w, &w->textures[idx]);
      }
    }
  }
  for (size_t i = 0; i < cb->n_touched; i++) {
    size_t idx = cb->touched_idx[i];
    if (idx < w->buffers_cap && w->buffers[idx].active) {
      if (w->buffers[idx].inflight_refs > 0u) w->buffers[idx].inflight_refs--;
      if (w->buffers[idx].deferred_refs > 0u) w->buffers[idx].deferred_refs--;
      if (cb->touched_written[i] && w->buffers[idx].deferred_write_refs > 0u) {
        w->buffers[idx].deferred_write_refs--;
      }
      if (w->buffers[idx].inflight_refs == 0u && w->buffers[idx].pending_destroy) {
        destroy_buffer_slot_now(w, &w->buffers[idx]);
      }
    }
  }
}

void deferred_cb_drop_all(worker_t *w) {
  while (w->deferred_cb_head) {
    vk_deferred_cb_t *cb = w->deferred_cb_head;
    w->deferred_cb_head = cb->next;
    if (!w->deferred_cb_head) w->deferred_cb_tail = NULL;
    if (w->deferred_cb_len > 0u) w->deferred_cb_len--;
    deferred_cb_unpin_refs(w, cb);
    deferred_cb_free_mem(cb);
  }
}

static uint64_t next_commit_touch_gen(worker_t *w) {
  uint64_t touch_gen = ++w->commit_gen;
  if (touch_gen == 0) {
    for (size_t i = 0; i < w->buffers_cap; i++) w->buffers[i].last_touch_gen = 0;
    for (size_t i = 0; i < w->pipelines_cap; i++) w->pipelines[i].last_touch_gen = 0;
    for (size_t i = 0; i < w->textures_cap; i++) w->textures[i].last_touch_gen = 0;
    for (size_t i = 0; i < w->samplers_cap; i++) w->samplers[i].last_touch_gen = 0;
    for (size_t i = 0; i < w->depth_stencils_cap; i++) w->depth_stencils[i].last_touch_gen = 0;
    for (size_t i = 0; i < w->render_pipelines_cap; i++) w->render_pipelines[i].last_touch_gen = 0;
    for (size_t i = 0; i < w->accel_structs_cap; i++) w->accel_structs[i].last_touch_gen = 0;
    touch_gen = ++w->commit_gen;
  }
  return touch_gen;
}

static bool commit_record_and_submit(vk_commit_ctx_t *ctx,
                                     vk_queue_t *q,
                                     uint32_t out_cap,
                                     bool early_replied,
                                     uint64_t seq) {
  worker_t *w = ctx->w;
  const struct kmtl_req_hdr *req = ctx->req;
  const uint8_t *stream = ctx->stream;
  uint32_t stream_len = ctx->stream_len;
  vk_cmd_slot_t *slot = ctx->slot;
  VkCommandBuffer cmd_buf = ctx->cmd_buf;
  ctx->queue_handle = q->handle;
  ctx->queue_seq = early_replied ? seq : (q->submitted_seq + 1ULL);

  slot_prepare_staging_for_client(w, slot, req->client_id);
  slot_reset_desc_pools(w, slot);
  ctx->use_ts = w->has_timestamps && slot->query_pool != VK_NULL_HANDLE;
  if (ctx->use_ts && w->has_host_query_reset && w->pfn_reset_query_pool) {
    w->pfn_reset_query_pool(w->device, slot->query_pool, 0u, 2u);
  }
  vkResetCommandBuffer(cmd_buf, 0);
  VkCommandBufferBeginInfo cbbi = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
      .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
  };
  if (vkBeginCommandBuffer(cmd_buf, &cbbi) != VK_SUCCESS) {
    (void)vk_commit_restore_guest_dmabuf_sync(w, slot);
    cmd_slot_release_idle(w, slot);
    if (early_replied) {
      fail_early_replied_queue(w, q, seq, KMTL_ERR_GPU, true);
      return false;
    }
    return send_err(w->sock_fd, KMTL_ERR_GPU, "vkBeginCommandBuffer failed", out_cap);
  }
  w->recording_cb = true;
  w->cb_record_gen++;
  comp_hw_invalidate(&ctx->comp_hw);

  if (ctx->use_ts) {
    if (!(w->has_host_query_reset && w->pfn_reset_query_pool)) {
      vkCmdResetQueryPool(cmd_buf, slot->query_pool, 0, 2);
    }
    vkCmdWriteTimestamp(cmd_buf, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, slot->query_pool, 0);
  }

  kido_vk_align_cache_reset(&slot->align_cache);
  sb_cache_reset(&ctx->sb_cache);
  slot->ro_const_half_mask = 0u;
  ctx->bound_bytes_cached_mask = 0u;
  ctx->bound_bytes_ro_mask = 0u;
  ctx->ro_const_buf = VK_NULL_HANDLE;

  /* Zero-initialize newly created device-local private buffers once before first GPU use. */
  if (vk_commit_record_priv_clears(w, cmd_buf, slot)) {
    ctx->any_gpu_cmd = true;
  }

  size_t pos = 0;
  while (pos < stream_len && !ctx->bad) {
    struct kmtl_cmd_hdr hdr;
    memcpy(&hdr, stream + pos, sizeof(hdr));
    const uint8_t *rec = stream + pos;
    pos += hdr.size;

    if (hdr.op == KMTL_CMD_END_ENCODER) {
      if (ctx->rs.active) {
        vk_cmd_record_end_render(ctx);
      } else {
        vk_cmd_record_end_compute(ctx);
      }
      ctx->cur_enc_id++;
    } else if (hdr.op == KMTL_CMD_PRESENT_DRAWABLE) {
      vk_cmd_record_present_drawable(ctx, rec);
    } else if (!vk_cmd_record_compute(ctx, &hdr, rec) &&
               !vk_cmd_record_blit(ctx, &hdr, rec) &&
               !vk_cmd_record_render(ctx, &hdr, rec, pos)) {
      /* Pass 1 already validated all opcodes. */
    }
  }

  if (!ctx->bad && ctx->rs.active) {
    w->pfn_cmd_end_rendering(ctx->cmd_buf);
    ctx->rs.active = false;
    comp_hw_invalidate_pc(&ctx->comp_hw);
  }
  slot = ctx->slot;
  cmd_buf = ctx->cmd_buf;
  if (!ctx->bad && ctx->any_gpu_cmd) {
    vk_commit_emit_host_read_barriers(w, cmd_buf, slot);
  }
  if (ctx->use_ts && ctx->any_gpu_cmd && !ctx->bad) {
    vkCmdWriteTimestamp(cmd_buf, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, slot->query_pool, 1);
  }
  if (!ctx->bad && vkEndCommandBuffer(cmd_buf) != VK_SUCCESS) {
    ctx->bad = true;
    ctx->gpu_fatal = ctx->did_intermediate_flush;
    ctx->bad_reason = "vkEndCommandBuffer failed";
  }
  w->recording_cb = false;
  if (ctx->bad) {
    if (w->aux_gpu_fault) ctx->gpu_fatal = true;
    if (ctx->submitted_pending) {
      /* Never reset a pending VkCommandBuffer or destroy objects while GPU execution may be active. */
      if (early_replied) {
        fail_early_replied_queue(w, q, seq, KMTL_ERR_GPU, false);
      } else {
        send_err(w->sock_fd, KMTL_ERR_GPU, ctx->bad_reason, out_cap);
      }
      return false;
    }
    slot_restore_tex_layouts(w, slot);
    slot_restore_tlas_blas_refs(w, slot);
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
    if (slot_has_deferred_shared_objects(slot) && w->slots_in_flight > 0) {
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
    if (!vk_commit_restore_guest_dmabuf_sync(w, slot)) {
      ctx->gpu_fatal = true;
    }
    cmd_slot_release_idle(w, slot);
    if (early_replied) {
      int32_t err_code = ctx->gpu_fatal ? KMTL_ERR_GPU : ctx->bad_status;
      fail_early_replied_queue(w, q, seq, err_code, true);
      return !ctx->gpu_fatal && q->last_error != KMTL_ERR_GPU;
    }
    if (ctx->gpu_fatal) {
      send_err(w->sock_fd, KMTL_ERR_GPU, ctx->bad_reason, out_cap);
      return false;
    }
    return send_err(w->sock_fd, ctx->bad_status, ctx->bad_reason, out_cap);
  }

  uint64_t submit_ns = ctx->did_intermediate_flush ? ctx->first_submit_ns : monotonic_ns();
  bool will_push = ctx->any_gpu_cmd || ctx->did_intermediate_flush || w->slots_in_flight > 0;
  if (will_push && !inflight_reserve(w, w->slots_in_flight + 1u)) {
    slot_restore_tex_layouts(w, slot);
    slot_restore_tlas_blas_refs(w, slot);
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
    bool safe_destroy = (!slot_has_deferred_shared_objects(slot) ||
                         w->slots_in_flight == 0 || drain_all_inflight(w));
    if (safe_destroy) {
      slot_destroy_deferred(w, slot);
      slot_reset_desc_pools(w, slot);
      (void)vk_commit_restore_guest_dmabuf_sync(w, slot);
      cmd_slot_release_idle(w, slot);
    }
    if (early_replied) {
      fail_early_replied_queue(w, q, seq, KMTL_ERR_NOMEM, safe_destroy);
      return safe_destroy && !ctx->did_intermediate_flush && q->last_error != KMTL_ERR_GPU;
    }
    if (ctx->did_intermediate_flush) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "failed to reserve in-flight command slot", out_cap);
      return false;
    }
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed to reserve in-flight command slot", out_cap);
  }
  if (ctx->any_gpu_cmd) {
    vkResetFences(w->device, 1, &slot->fence);
    VkSubmitInfo si = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
        .commandBufferCount = 1,
        .pCommandBuffers = &cmd_buf,
    };
    VkResult vr = vkQueueSubmit(w->queue, 1, &si, slot->fence);
    if (vr != VK_SUCCESS) {
      slot_restore_tex_layouts(w, slot);
      slot_restore_tlas_blas_refs(w, slot);
      bool safe_destroy = (!slot_has_deferred_shared_objects(slot) ||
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
    slot_export_sync_fd(w, slot);
    w->stats.queue_submits++;
    for (size_t i = 0; i < slot->n_touched; i++) {
      vk_buffer_t *b = &w->buffers[slot->touched_idx[i]];
      if (b->active && b->needs_clear) b->needs_clear = false;
      if (b->active && slot->touched_written[i]) {
        vk_buf_bump_write_gen(b);
        if (vk_buf_is_guest_dmabuf(b)) b->dmabuf_sync_st.gpu_written = true;
      }
    }
  }

  if (slot->has_present && w->kms.enabled) {
    vk_texture_t *ptx = find_texture(w, slot->present_tex_handle, req->client_id);
    if (ptx) {
      (void)present_texture(w, ptx, VK_NULL_HANDLE, NULL, 0u, KIDO_PRESENT_KMS, NULL);
    }
  }
  if (slot->has_present && w->seamless.enabled) {
    vk_texture_t *ptx = find_texture(w, slot->present_tex_handle, req->client_id);
    if (ptx) {
      kido_vk_seamless_record_display_present(w, ptx);
    }
  }

  if (!early_replied) {
    seq = ++q->submitted_seq;
  }
  w->last_submit_ns = submit_ns;
  if (!ctx->any_gpu_cmd && !ctx->did_intermediate_flush && w->slots_in_flight == 0) {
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
    if (!vk_commit_restore_guest_dmabuf_sync(w, slot)) {
      cmd_slot_release_idle(w, slot);
      if (early_replied) {
        fail_early_replied_queue(w, q, seq, KMTL_ERR_GPU, true);
      } else {
        send_err(w->sock_fd, KMTL_ERR_GPU, "DMA_BUF_SYNC_START restore failed on no-op commit", out_cap);
      }
      return false;
    }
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
    slot->has_gpu_cmd = ctx->any_gpu_cmd;
    slot->had_timestamps = ctx->use_ts && ctx->any_gpu_cmd && !ctx->did_intermediate_flush;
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
      slot_pin_tex_backing(w, slot->used_tex_idx[i]);
    }
    for (size_t i = 0; i < slot->n_used_samps; i++) {
      w->samplers[slot->used_samp_idx[i]].inflight_refs++;
    }
    for (size_t i = 0; i < slot->n_used_ds; i++) {
      w->depth_stencils[slot->used_ds_idx[i]].inflight_refs++;
    }
    for (size_t i = 0; i < slot->n_used_rpsos; i++) {
      w->render_pipelines[slot->used_rpso_idx[i]].inflight_refs++;
    }
    for (size_t i = 0; i < slot->n_used_as; i++) {
      w->accel_structs[slot->used_as_idx[i]].inflight_refs++;
    }
    if (slot->ro_const_half_mask != 0u) {
      vk_client_t *rcl = find_client(w, req->client_id);
      if (rcl) {
        if (slot->ro_const_half_mask & 1u) rcl->ro_const.half_inflight[0]++;
        if (slot->ro_const_half_mask & 2u) rcl->ro_const.half_inflight[1]++;
      }
    }
    inflight_push(w, slot);
  }

  if (!early_replied && (req->arg0 & KMTL_COMMIT_WAIT_COMPLETED)) {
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

static bool execute_one_deferred_cb_impl(worker_t *w, vk_deferred_cb_t *cb) {
  vk_queue_t *q = find_queue(w, cb->queue_handle, cb->req.client_id);
  if (!q) {
    deferred_cb_unpin_refs(w, cb);
    deferred_cb_free_mem(cb);
    return true;
  }
  if (deferred_cb_has_failed_rpso(w, cb)) {
    fail_early_replied_queue(w, q, cb->seq, KMTL_ERR_COMPILE, true);
    deferred_cb_unpin_refs(w, cb);
    deferred_cb_free_mem(cb);
    return true;
  }
  if (w->max_inflight_cmds > 0 && w->slots_in_flight >= w->max_inflight_cmds) {
    if (!retire_oldest_slot(w, NULL)) {
      fail_early_replied_queue(w, q, cb->seq, KMTL_ERR_GPU, false);
      deferred_cb_unpin_refs(w, cb);
      deferred_cb_free_mem(cb);
      return false;
    }
  }
  vk_cmd_slot_t *slot = cmd_slot_acquire_for_client(w, cb->req.client_id);
  if (!slot && w->slots_in_flight > 0) {
    if (!retire_oldest_slot(w, NULL)) {
      fail_early_replied_queue(w, q, cb->seq, KMTL_ERR_GPU, false);
      deferred_cb_unpin_refs(w, cb);
      deferred_cb_free_mem(cb);
      return false;
    }
    slot = cmd_slot_acquire_for_client(w, cb->req.client_id);
  }
  if (!slot) {
    fail_early_replied_queue(w, q, cb->seq, KMTL_ERR_NOMEM, true);
    deferred_cb_unpin_refs(w, cb);
    deferred_cb_free_mem(cb);
    return true;
  }
  slot_clear_tracking(slot);
  uint64_t touch_gen = next_commit_touch_gen(w);

  bool copy_ok = true;
  for (size_t i = 0; i < cb->n_touched && copy_ok; i++) {
    copy_ok = slot_push_touched_buf(slot, cb->touched_idx[i], cb->touched_written[i], NULL);
  }
  for (size_t i = 0; i < cb->n_used_psos && copy_ok; i++) {
    copy_ok = slot_push_size(&slot->used_pso_idx, &slot->n_used_psos, &slot->cap_used_psos,
                             cb->used_pso_idx[i]);
  }
  for (size_t i = 0; i < cb->n_used_texs && copy_ok; i++) {
    copy_ok = slot_push_size(&slot->used_tex_idx, &slot->n_used_texs, &slot->cap_used_texs,
                             cb->used_tex_idx[i]);
    if (copy_ok && cb->used_tex_idx[i] < w->textures_cap) {
      w->textures[cb->used_tex_idx[i]].last_touch_gen = touch_gen;
    }
  }
  for (size_t i = 0; i < cb->n_used_samps && copy_ok; i++) {
    copy_ok = slot_push_size(&slot->used_samp_idx, &slot->n_used_samps, &slot->cap_used_samps,
                             cb->used_samp_idx[i]);
  }
  for (size_t i = 0; i < cb->n_used_ds && copy_ok; i++) {
    copy_ok = slot_push_size(&slot->used_ds_idx, &slot->n_used_ds, &slot->cap_used_ds,
                             cb->used_ds_idx[i]);
  }
  for (size_t i = 0; i < cb->n_used_rpsos && copy_ok; i++) {
    copy_ok = slot_push_size(&slot->used_rpso_idx, &slot->n_used_rpsos, &slot->cap_used_rpsos,
                             cb->used_rpso_idx[i]);
  }
  for (size_t i = 0; i < cb->n_used_as && copy_ok; i++) {
    copy_ok = slot_push_size(&slot->used_as_idx, &slot->n_used_as, &slot->cap_used_as,
                             cb->used_as_idx[i]);
  }
  if (!copy_ok) {
    cmd_slot_release_idle(w, slot);
    fail_early_replied_queue(w, q, cb->seq, KMTL_ERR_NOMEM, true);
    deferred_cb_unpin_refs(w, cb);
    deferred_cb_free_mem(cb);
    return true;
  }
  bool mat_fatal = false;
  if (!vk_tex_materialize_slot_astc(w, slot, &mat_fatal)) {
    cmd_slot_release_idle(w, slot);
    fail_early_replied_queue(w, q, cb->seq, mat_fatal ? KMTL_ERR_GPU : KMTL_ERR_NOMEM, !mat_fatal);
    deferred_cb_unpin_refs(w, cb);
    deferred_cb_free_mem(cb);
    return !mat_fatal;
  }
  if (!slot_snapshot_tex_layouts(w, slot)) {
    cmd_slot_release_idle(w, slot);
    fail_early_replied_queue(w, q, cb->seq, KMTL_ERR_NOMEM, true);
    deferred_cb_unpin_refs(w, cb);
    deferred_cb_free_mem(cb);
    return true;
  }

  vk_commit_ctx_t ctx;
  memset(&ctx, 0, offsetof(vk_commit_ctx_t, rs));
  ctx.w = w;
  ctx.req = &cb->req;
  ctx.stream = cb->stream;
  ctx.stream_len = cb->stream_len;
  ctx.slot = slot;
  ctx.cmd_buf = slot->cmd_buf;
  ctx.touch_gen = touch_gen;
  ctx.g_bytes_align = gfx_bytes_align(w);
  ctx.bad_status = KMTL_ERR_COMPILE;
  ctx.bad_reason = "deferred command buffer failed";
  ctx.cur_pso_idx = -1;
  ctx.rs.active = false;
  ctx.rs.cur_rpso_idx = -1;
  for (uint32_t s = 0; s < KMTL_MAX_BUFFER_SLOTS; s++) {
    ctx.bound_buf_idx[s] = -1;
    ctx.comp_accel_idx[s] = -1;
  }
  for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_TEXTURES; i++) ctx.comp_tex_idx[i] = -1;
  for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_SAMPLERS; i++) ctx.comp_samp_idx[i] = -1;
  ctx.cur_enc_id = (w->commit_gen << 24) + 1ULL;

  if (!vk_commit_sync_input_buffers(&ctx, cb->host_preflushed, true, 0u)) {
    fail_early_replied_queue(w, q, cb->seq, KMTL_ERR_GPU, false);
    deferred_cb_unpin_refs(w, cb);
    deferred_cb_free_mem(cb);
    return false;
  }

  w->recording_deferred_cb = true;
  bool ok = commit_record_and_submit(&ctx, q, 0u, true, cb->seq);
  w->recording_deferred_cb = false;

  deferred_cb_unpin_refs(w, cb);
  deferred_cb_free_mem(cb);
  return ok;
}

static bool execute_one_deferred_cb(worker_t *w, vk_deferred_cb_t *cb) {
  bool prev_exec = w->executing_deferred_cb;
  w->executing_deferred_cb = true;
  bool ok = execute_one_deferred_cb_impl(w, cb);
  w->executing_deferred_cb = prev_exec;
  return ok;
}

bool deferred_cb_drain_ready(worker_t *w) {
  if (w->executing_deferred_cb) return true;
  (void)async_compiler_reap(w);
  while (w->deferred_cb_head) {
    if (!deferred_cb_is_ready(w, w->deferred_cb_head)) break;
    vk_deferred_cb_t *cb = w->deferred_cb_head;
    w->deferred_cb_head = cb->next;
    if (!w->deferred_cb_head) w->deferred_cb_tail = NULL;
    if (w->deferred_cb_len > 0u) w->deferred_cb_len--;
    if (!execute_one_deferred_cb(w, cb)) return false;
  }
  return true;
}

bool deferred_cb_drain_all(worker_t *w, bool has_deadline, uint64_t deadline_ns, bool *out_timed_out) {
  if (out_timed_out) *out_timed_out = false;
  if (w->executing_deferred_cb) return true;
  while (w->deferred_cb_head) {
    if (!deferred_cb_drain_ready(w)) return false;
    if (!w->deferred_cb_head) break;
    bool timed_out = false;
    if (!async_compiler_wait_one(w, has_deadline, deadline_ns, &timed_out)) {
      if (timed_out) {
        if (out_timed_out) *out_timed_out = true;
        return false;
      }
      /* No compile jobs left in flight; drain remaining deferred CBs immediately. */
      if (!deferred_cb_drain_ready(w)) return false;
      break;
    }
  }
  return w->deferred_cb_head == NULL;
}

static bool enqueue_deferred_cb(worker_t *w,
                                const struct kmtl_req_hdr *req,
                                const uint8_t *stream,
                                uint32_t stream_len,
                                bool host_preflushed,
                                vk_cmd_slot_t *slot,
                                uint64_t queue_handle,
                                uint64_t seq) {
  vk_deferred_cb_t *cb = calloc(1, sizeof(*cb));
  if (!cb) return false;
  cb->req = *req;
  cb->stream_len = stream_len;
  cb->host_preflushed = host_preflushed;
  cb->queue_handle = queue_handle;
  cb->seq = seq;
  if (stream_len > 0u) {
    cb->stream = malloc(stream_len);
    if (!cb->stream) { deferred_cb_free_mem(cb); return false; }
    memcpy(cb->stream, stream, stream_len);
  }
  if (slot->n_touched > 0u) {
    cb->touched_idx = malloc(slot->n_touched * sizeof(*cb->touched_idx));
    cb->touched_written = malloc(slot->n_touched * sizeof(*cb->touched_written));
    if (!cb->touched_idx || !cb->touched_written) { deferred_cb_free_mem(cb); return false; }
    memcpy(cb->touched_idx, slot->touched_idx, slot->n_touched * sizeof(*cb->touched_idx));
    memcpy(cb->touched_written, slot->touched_written, slot->n_touched * sizeof(*cb->touched_written));
    cb->n_touched = slot->n_touched;
  }
  if (slot->n_used_psos > 0u) {
    cb->used_pso_idx = malloc(slot->n_used_psos * sizeof(*cb->used_pso_idx));
    if (!cb->used_pso_idx) { deferred_cb_free_mem(cb); return false; }
    memcpy(cb->used_pso_idx, slot->used_pso_idx, slot->n_used_psos * sizeof(*cb->used_pso_idx));
    cb->n_used_psos = slot->n_used_psos;
  }
  if (slot->n_used_texs > 0u) {
    cb->used_tex_idx = malloc(slot->n_used_texs * sizeof(*cb->used_tex_idx));
    if (!cb->used_tex_idx) { deferred_cb_free_mem(cb); return false; }
    memcpy(cb->used_tex_idx, slot->used_tex_idx, slot->n_used_texs * sizeof(*cb->used_tex_idx));
    cb->n_used_texs = slot->n_used_texs;
  }
  if (slot->n_used_samps > 0u) {
    cb->used_samp_idx = malloc(slot->n_used_samps * sizeof(*cb->used_samp_idx));
    if (!cb->used_samp_idx) { deferred_cb_free_mem(cb); return false; }
    memcpy(cb->used_samp_idx, slot->used_samp_idx, slot->n_used_samps * sizeof(*cb->used_samp_idx));
    cb->n_used_samps = slot->n_used_samps;
  }
  if (slot->n_used_ds > 0u) {
    cb->used_ds_idx = malloc(slot->n_used_ds * sizeof(*cb->used_ds_idx));
    if (!cb->used_ds_idx) { deferred_cb_free_mem(cb); return false; }
    memcpy(cb->used_ds_idx, slot->used_ds_idx, slot->n_used_ds * sizeof(*cb->used_ds_idx));
    cb->n_used_ds = slot->n_used_ds;
  }
  if (slot->n_used_rpsos > 0u) {
    cb->used_rpso_idx = malloc(slot->n_used_rpsos * sizeof(*cb->used_rpso_idx));
    if (!cb->used_rpso_idx) { deferred_cb_free_mem(cb); return false; }
    memcpy(cb->used_rpso_idx, slot->used_rpso_idx, slot->n_used_rpsos * sizeof(*cb->used_rpso_idx));
    cb->n_used_rpsos = slot->n_used_rpsos;
  }
  if (slot->n_used_as > 0u) {
    cb->used_as_idx = malloc(slot->n_used_as * sizeof(*cb->used_as_idx));
    if (!cb->used_as_idx) { deferred_cb_free_mem(cb); return false; }
    memcpy(cb->used_as_idx, slot->used_as_idx, slot->n_used_as * sizeof(*cb->used_as_idx));
    cb->n_used_as = slot->n_used_as;
  }

  /* Pin all referenced resources while this CB waits for background pipeline compilation. */
  for (size_t i = 0; i < cb->n_touched; i++) {
    w->buffers[cb->touched_idx[i]].inflight_refs++;
    w->buffers[cb->touched_idx[i]].deferred_refs++;
    if (cb->touched_written[i]) w->buffers[cb->touched_idx[i]].deferred_write_refs++;
  }
  for (size_t i = 0; i < cb->n_used_psos; i++) w->pipelines[cb->used_pso_idx[i]].inflight_refs++;
  for (size_t i = 0; i < cb->n_used_texs; i++) w->textures[cb->used_tex_idx[i]].inflight_refs++;
  for (size_t i = 0; i < cb->n_used_samps; i++) w->samplers[cb->used_samp_idx[i]].inflight_refs++;
  for (size_t i = 0; i < cb->n_used_ds; i++) w->depth_stencils[cb->used_ds_idx[i]].inflight_refs++;
  for (size_t i = 0; i < cb->n_used_rpsos; i++) w->render_pipelines[cb->used_rpso_idx[i]].inflight_refs++;
  for (size_t i = 0; i < cb->n_used_as; i++) w->accel_structs[cb->used_as_idx[i]].inflight_refs++;

  if (w->deferred_cb_tail) {
    w->deferred_cb_tail->next = cb;
  } else {
    w->deferred_cb_head = cb;
  }
  w->deferred_cb_tail = cb;
  w->deferred_cb_len++;
  return true;
}

static bool cb_prepare_header_spec_variants(worker_t *w,
                                            const struct kmtl_req_hdr *req,
                                            const uint8_t *stream,
                                            uint32_t stream_len,
                                            const vk_cmd_slot_t *slot) {
  if (!w->enable_header_spec || !w->async_compiler.initialized || !w->async_compiler.enabled) {
    return false;
  }
  bool any_rpso_has_spec = false;
  for (size_t i = 0; i < slot->n_used_rpsos; i++) {
    size_t ridx = slot->used_rpso_idx[i];
    if (ridx < w->render_pipelines_cap && w->render_pipelines[ridx].active &&
        w->render_pipelines[ridx].has_header_spec) {
      any_rpso_has_spec = true;
      break;
    }
  }
  if (!any_rpso_has_spec) return false;

  bool any_pending = false;
  bool in_render = false;
  bool rp_uses_legacy = false;
  vk_render_pipeline_t *cur_rpso = NULL;
  uint32_t fill_mode = 0u;
  uint32_t depth_clip_mode = 0u;
  ptrdiff_t buf_idx[KMTL_MAX_BUFFER_SLOTS];
  uint64_t buf_off[KMTL_MAX_BUFFER_SLOTS];
  bool is_bytes[KMTL_MAX_BUFFER_SLOTS];
  const uint8_t *bytes_src[KMTL_MAX_BUFFER_SLOTS];
  uint32_t bytes_len[KMTL_MAX_BUFFER_SLOTS];
  for (uint32_t i = 0; i < KMTL_MAX_BUFFER_SLOTS; i++) {
    buf_idx[i] = -1;
    buf_off[i] = 0ULL;
    is_bytes[i] = false;
    bytes_src[i] = NULL;
    bytes_len[i] = 0u;
  }

  size_t pos = 0u;
  while (pos < stream_len) {
    struct kmtl_cmd_hdr hdr;
    memcpy(&hdr, stream + pos, sizeof(hdr));
    const uint8_t *rec = stream + pos;
    pos += hdr.size;

    if (hdr.op == KMTL_CMD_BEGIN_RENDER_PASS) {
      in_render = true;
      cur_rpso = NULL;
      fill_mode = 0u;
      depth_clip_mode = 0u;
      for (uint32_t i = 0; i < KMTL_MAX_BUFFER_SLOTS; i++) {
        buf_idx[i] = -1;
        buf_off[i] = 0ULL;
        is_bytes[i] = false;
        bytes_src[i] = NULL;
        bytes_len[i] = 0u;
      }
      uint32_t fbfetch_mask = 0u;
      size_t scan = pos;
      while (scan < stream_len) {
        struct kmtl_cmd_hdr sh;
        memcpy(&sh, stream + scan, sizeof(sh));
        const uint8_t *srec = stream + scan;
        scan += sh.size;
        if (sh.op == KMTL_CMD_END_ENCODER) break;
        if (sh.op == KMTL_CMD_SET_RENDER_PIPELINE) {
          struct kmtl_cmd_set_state sc;
          memcpy(&sc, srec, sizeof(sc));
          vk_render_pipeline_t *srp = find_render_pipeline(w, sc.state_handle, req->client_id);
          if (srp && srp->has_frag) fbfetch_mask |= srp->frag_spv.input_att_mask;
        }
      }
      rp_uses_legacy = (fbfetch_mask != 0u) && !w->has_dynamic_rendering_local_read;
    } else if (hdr.op == KMTL_CMD_END_ENCODER) {
      in_render = false;
      cur_rpso = NULL;
    } else if (!in_render) {
      continue;
    } else if (hdr.op == KMTL_CMD_SET_RENDER_PIPELINE) {
      struct kmtl_cmd_set_state c;
      memcpy(&c, rec, sizeof(c));
      cur_rpso = find_render_pipeline(w, c.state_handle, req->client_id);
    } else if (hdr.op == KMTL_CMD_SET_TRIANGLE_FILL_MODE) {
      struct kmtl_cmd_set_u32 c;
      memcpy(&c, rec, sizeof(c));
      fill_mode = c.value;
    } else if (hdr.op == KMTL_CMD_SET_DEPTH_CLIP_MODE) {
      struct kmtl_cmd_set_u32 c;
      memcpy(&c, rec, sizeof(c));
      depth_clip_mode = c.value;
    } else if (hdr.op == KMTL_CMD_SET_FRAGMENT_BUFFER) {
      struct kmtl_cmd_set_buffer c;
      memcpy(&c, rec, sizeof(c));
      if (c.index < KMTL_MAX_BUFFER_SLOTS) {
        is_bytes[c.index] = false;
        bytes_src[c.index] = NULL;
        bytes_len[c.index] = 0u;
        buf_idx[c.index] = c.buf_handle ? find_buffer_idx(w, c.buf_handle, req->client_id) : -1;
        buf_off[c.index] = c.offset;
      }
    } else if (hdr.op == KMTL_CMD_SET_FRAGMENT_BUFFER_OFFSET) {
      struct kmtl_cmd_set_buffer_offset c;
      memcpy(&c, rec, sizeof(c));
      if (c.index < KMTL_MAX_BUFFER_SLOTS) buf_off[c.index] = c.offset;
    } else if (hdr.op == KMTL_CMD_SET_FRAGMENT_BYTES) {
      struct kmtl_cmd_set_bytes c;
      memcpy(&c, rec, sizeof(c));
      if (c.index < KMTL_MAX_BUFFER_SLOTS) {
        buf_idx[c.index] = -1;
        buf_off[c.index] = 0ULL;
        is_bytes[c.index] = true;
        bytes_src[c.index] = rec + sizeof(c);
        bytes_len[c.index] = c.length;
      }
    } else if (cur_rpso && cur_rpso->has_header_spec &&
               (hdr.op == KMTL_CMD_DRAW_PRIMITIVES ||
                hdr.op == KMTL_CMD_DRAW_INDEXED_PRIMITIVES ||
                hdr.op == KMTL_CMD_DRAW_PRIMITIVES_INDIRECT ||
                hdr.op == KMTL_CMD_DRAW_INDEXED_PRIMITIVES_INDIRECT)) {
      uint32_t prim_type = 3u;
      if (hdr.op == KMTL_CMD_DRAW_PRIMITIVES) {
        struct kmtl_cmd_draw_primitives c;
        memcpy(&c, rec, sizeof(c));
        prim_type = c.primitive_type;
      } else if (hdr.op == KMTL_CMD_DRAW_INDEXED_PRIMITIVES) {
        struct kmtl_cmd_draw_indexed c;
        memcpy(&c, rec, sizeof(c));
        prim_type = c.primitive_type;
      } else if (hdr.op == KMTL_CMD_DRAW_PRIMITIVES_INDIRECT) {
        struct kmtl_cmd_draw_indirect c;
        memcpy(&c, rec, sizeof(c));
        prim_type = c.primitive_type;
      } else {
        struct kmtl_cmd_draw_indexed_indirect c;
        memcpy(&c, rec, sizeof(c));
        prim_type = c.primitive_type;
      }
      VkPrimitiveTopology vk_topo = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;
      if (kido_vk_map_primitive_type(prim_type, &vk_topo)) {
        uint32_t topo_class = kido_vk_topology_class(vk_topo);
        uint32_t spec_vals[KIDO_VK_SPEC_MAX_WORDS];
        if (extract_draw_header_spec_vals(w, cur_rpso, slot, buf_idx, buf_off,
                                          is_bytes, bytes_src, bytes_len, spec_vals)) {
          bool pend = false;
          if (rpso_ensure_header_spec_async(w, cur_rpso, topo_class, fill_mode, depth_clip_mode,
                                            rp_uses_legacy, spec_vals, &pend) && pend) {
            any_pending = true;
          }
        }
      }
    }
  }
  return any_pending;
}

static bool cb_prepare_compute_pso_variants(worker_t *w,
                                            const struct kmtl_req_hdr *req,
                                            const uint8_t *stream,
                                            uint32_t stream_len,
                                            const vk_cmd_slot_t *slot) {
  if (!w->async_compiler.initialized || !w->async_compiler.enabled || slot->n_used_psos == 0u) {
    return false;
  }

  bool any_pending = false;
  bool in_comp = false;
  vk_pipeline_t *cur_pso = NULL;
  ptrdiff_t comp_tex_idx[KMTL_VK_MAX_GFX_TEXTURES];
  uint32_t tg_mem_bytes[KMTL_MAX_TG_MEM_SLOTS];
  for (uint32_t i = 0u; i < KMTL_VK_MAX_GFX_TEXTURES; i++) comp_tex_idx[i] = -1;
  memset(tg_mem_bytes, 0, sizeof(tg_mem_bytes));

  size_t pos = 0u;
  while (pos < stream_len) {
    struct kmtl_cmd_hdr hdr;
    memcpy(&hdr, stream + pos, sizeof(hdr));
    const uint8_t *rec = stream + pos;
    pos += hdr.size;

    if (hdr.op == KMTL_CMD_BEGIN_COMPUTE) {
      in_comp = true;
      cur_pso = NULL;
      for (uint32_t i = 0u; i < KMTL_VK_MAX_GFX_TEXTURES; i++) comp_tex_idx[i] = -1;
      memset(tg_mem_bytes, 0, sizeof(tg_mem_bytes));
    } else if (hdr.op == KMTL_CMD_END_ENCODER) {
      in_comp = false;
      cur_pso = NULL;
    } else if (!in_comp) {
      continue;
    } else if (hdr.op == KMTL_CMD_SET_PIPELINE) {
      struct kmtl_cmd_set_pipeline c;
      memcpy(&c, rec, sizeof(c));
      cur_pso = find_pipeline(w, c.pso_handle, req->client_id);
    } else if (hdr.op == KMTL_CMD_SET_COMPUTE_TEXTURE) {
      struct kmtl_cmd_set_texture c;
      memcpy(&c, rec, sizeof(c));
      if (c.index < KMTL_VK_MAX_GFX_TEXTURES) {
        comp_tex_idx[c.index] = c.tex_handle ? find_texture_idx(w, c.tex_handle, req->client_id) : -1;
      }
    } else if (hdr.op == KMTL_CMD_SET_TG_MEM) {
      struct kmtl_cmd_set_tg_mem c;
      memcpy(&c, rec, sizeof(c));
      if (c.index < KMTL_MAX_TG_MEM_SLOTS) {
        tg_mem_bytes[c.index] = c.length;
      }
    } else if (cur_pso &&
               (hdr.op == KMTL_CMD_DISPATCH_THREADGROUPS ||
                hdr.op == KMTL_CMD_DISPATCH_THREADS ||
                hdr.op == KMTL_CMD_DISPATCH_INDIRECT)) {
      uint32_t tx = 1u, ty = 1u, tz = 1u;
      if (hdr.op == KMTL_CMD_DISPATCH_INDIRECT) {
        struct kmtl_cmd_dispatch_indirect c;
        memcpy(&c, rec, sizeof(c));
        tx = (uint32_t)c.tx;
        ty = (uint32_t)c.ty;
        tz = (uint32_t)c.tz;
      } else {
        struct kmtl_cmd_dispatch c;
        memcpy(&c, rec, sizeof(c));
        tx = (uint32_t)c.tx;
        ty = (uint32_t)c.ty;
        tz = (uint32_t)c.tz;
      }
      bool pend = false;
      if (pso_ensure_spec_async(w, cur_pso, tx, ty, tz, comp_tex_idx, tg_mem_bytes, &pend) &&
          pend) {
        any_pending = true;
      }
    }
  }
  return any_pending;
}

static void commit_refresh_touch_gen(worker_t *w, vk_commit_ctx_t *ctx, const vk_cmd_slot_t *slot) {
  if (!w || !ctx || !slot || w->commit_gen == ctx->touch_gen) return;
  ctx->touch_gen = next_commit_touch_gen(w);
  ctx->cur_enc_id = (ctx->touch_gen << 24) + 1ULL;
  for (size_t i = 0u; i < slot->n_used_texs; i++) {
    size_t tidx = slot->used_tex_idx[i];
    if (tidx < w->textures_cap) w->textures[tidx].last_touch_gen = ctx->touch_gen;
  }
  for (size_t i = 0u; i < slot->n_touched; i++) {
    size_t bidx = slot->touched_idx[i];
    if (bidx < w->buffers_cap) {
      w->buffers[bidx].last_touch_gen = ctx->touch_gen;
      w->buffers[bidx].last_touch_pos = i;
    }
  }
  for (size_t i = 0u; i < slot->n_used_psos; i++) {
    size_t pidx = slot->used_pso_idx[i];
    if (pidx < w->pipelines_cap) w->pipelines[pidx].last_touch_gen = ctx->touch_gen;
  }
  for (size_t i = 0u; i < slot->n_used_samps; i++) {
    size_t sidx = slot->used_samp_idx[i];
    if (sidx < w->samplers_cap) w->samplers[sidx].last_touch_gen = ctx->touch_gen;
  }
  for (size_t i = 0u; i < slot->n_used_ds; i++) {
    size_t didx = slot->used_ds_idx[i];
    if (didx < w->depth_stencils_cap) w->depth_stencils[didx].last_touch_gen = ctx->touch_gen;
  }
  for (size_t i = 0u; i < slot->n_used_rpsos; i++) {
    size_t ridx = slot->used_rpso_idx[i];
    if (ridx < w->render_pipelines_cap) w->render_pipelines[ridx].last_touch_gen = ctx->touch_gen;
  }
  for (size_t i = 0u; i < slot->n_used_as; i++) {
    size_t aidx = slot->used_as_idx[i];
    if (aidx < w->accel_structs_cap) w->accel_structs[aidx].last_touch_gen = ctx->touch_gen;
  }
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

  /* Opportunistically retire completed slots & ready deferred CBs, and enforce quota. */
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
  vk_cmd_slot_t *slot = cmd_slot_acquire_for_client(w, req->client_id);
  if (!slot && w->slots_in_flight > 0) {
    if (!retire_oldest_slot(w, NULL)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "previous GPU command buffer failed or timed out", out_cap);
      return false;
    }
    slot = cmd_slot_acquire_for_client(w, req->client_id);
  }
  if (!slot) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed to allocate command buffer slot", out_cap);
  }
  slot_clear_tracking(slot);

  uint64_t touch_gen = next_commit_touch_gen(w);

  vk_commit_ctx_t ctx;
  memset(&ctx, 0, offsetof(vk_commit_ctx_t, rs));
  ctx.w = w;
  ctx.req = req;
  ctx.stream = stream;
  ctx.stream_len = stream_len;
  ctx.slot = slot;
  ctx.cmd_buf = slot->cmd_buf;
  ctx.touch_gen = touch_gen;
  ctx.g_bytes_align = gfx_bytes_align(w);
  ctx.bad_status = KMTL_ERR_INVAL;
  ctx.bad_reason = "invalid command stream";
  ctx.cur_pso_idx = -1;
  ctx.rs.active = false;
  ctx.rs.cur_rpso_idx = -1;
  for (uint32_t s = 0; s < KMTL_MAX_BUFFER_SLOTS; s++) {
    ctx.bound_buf_idx[s] = -1;
    ctx.comp_accel_idx[s] = -1;
  }
  for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_TEXTURES; i++) ctx.comp_tex_idx[i] = -1;
  for (uint32_t i = 0; i < KMTL_VK_MAX_GFX_SAMPLERS; i++) ctx.comp_samp_idx[i] = -1;
  ctx.cur_enc_id = (w->commit_gen << 24) + 1ULL;

  if (!vk_commit_validate_stream(&ctx)) {
    cmd_slot_release_idle(w, slot);
    return send_err(w->sock_fd, ctx.bad_status, ctx.bad_reason, out_cap);
  }

  /* Reap any compile completions before deciding whether this CB must defer. */
  if (!deferred_cb_drain_ready(w)) {
    cmd_slot_release_idle(w, slot);
    send_err(w->sock_fd, KMTL_ERR_GPU, "deferred GPU command buffer failed", out_cap);
    return false;
  }

  bool can_early_reply =
      ((req->arg0 & (KMTL_COMMIT_WAIT_COMPLETED | KMTL_COMMIT_WAIT_SCHEDULED)) == 0 &&
       q->comp_slot_idx > 0 && q->last_error == 0);
  bool any_spec_pending = cb_prepare_header_spec_variants(w, req, stream, stream_len, slot);
  bool any_comp_pending = (can_early_reply || w->deferred_cb_len > 0u) &&
                          cb_prepare_compute_pso_variants(w, req, stream, stream_len, slot);
  bool need_defer = (w->deferred_cb_len > 0u) || any_spec_pending || any_comp_pending ||
                    slot_references_compiling_rpso(w, slot) ||
                    slot_references_compiling_pso(w, slot);

  if (need_defer && can_early_reply) {
    /* Bound deferred CB backlog cleanly by waiting for the front CB when full. */
    while (w->deferred_cb_len >= KMTL_MAX_DEFERRED_CBS) {
      if (!async_compiler_wait_one(w, false, 0ULL, NULL)) break;
      if (!deferred_cb_drain_ready(w)) {
        cmd_slot_release_idle(w, slot);
        send_err(w->sock_fd, KMTL_ERR_GPU, "deferred GPU command buffer failed", out_cap);
        return false;
      }
    }
    if (w->deferred_cb_len > 0u ||
        slot_references_compiling_rpso(w, slot) ||
        slot_references_compiling_pso(w, slot)) {
      uint64_t seq = ++q->submitted_seq;
      if (!enqueue_deferred_cb(w, req, stream, stream_len, host_preflushed, slot, q->handle, seq)) {
        q->submitted_seq--;
        cmd_slot_release_idle(w, slot);
        return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM deferring command buffer", out_cap);
      }
      cmd_slot_release_idle(w, slot);
      struct kmtl_resp_hdr resp;
      memset(&resp, 0, sizeof(resp));
      resp.status = KMTL_OK;
      resp.arg0 = seq;
      return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
    }
  } else if (need_defer) {
    /* Synchronous commit: drain earlier deferred CBs and wait for referenced compiles. */
    if (!deferred_cb_drain_all(w, false, 0ULL, NULL)) {
      cmd_slot_release_idle(w, slot);
      send_err(w->sock_fd, KMTL_ERR_GPU, "deferred GPU command buffer failed", out_cap);
      return false;
    }
    while (slot_references_compiling_rpso(w, slot) || slot_references_compiling_pso(w, slot)) {
      if (!async_compiler_wait_one(w, false, 0ULL, NULL)) break;
    }
  }

  /* Draining deferred CBs advances w->commit_gen and overwrites last_touch_gen on shared
   * textures; re-align ctx.touch_gen and restamp this slot's touched resources monotonically. */
  commit_refresh_touch_gen(w, &ctx, slot);

  if (!vk_commit_sync_input_buffers(&ctx, host_preflushed, false, out_cap)) {
    return false;
  }

  bool mat_fatal = false;
  if (!vk_tex_materialize_slot_astc(w, slot, &mat_fatal)) {
    (void)vk_commit_restore_guest_dmabuf_sync(w, slot);
    cmd_slot_release_idle(w, slot);
    send_err(w->sock_fd, mat_fatal ? KMTL_ERR_GPU : KMTL_ERR_NOMEM,
             "lazy ASTC texture materialization failed", out_cap);
    return !mat_fatal;
  }
  commit_refresh_touch_gen(w, &ctx, slot);

  /* Snapshot mip_layouts before Pass 3 recording so failed unsubmitted CBs can roll back cleanly. */
  if (!slot_snapshot_tex_layouts(w, slot)) {
    (void)vk_commit_restore_guest_dmabuf_sync(w, slot);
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
  if (can_early_reply) {
    seq = ++q->submitted_seq;
    struct kmtl_resp_hdr resp;
    memset(&resp, 0, sizeof(resp));
    resp.status = KMTL_OK;
    resp.arg0 = seq;
    if (!send_resp(w->sock_fd, resp, NULL, 0, out_cap)) {
      (void)vk_commit_restore_guest_dmabuf_sync(w, slot);
      cmd_slot_release_idle(w, slot);
      return false;
    }
    early_replied = true;
  }

  return commit_record_and_submit(&ctx, q, out_cap, early_replied, seq);
}
