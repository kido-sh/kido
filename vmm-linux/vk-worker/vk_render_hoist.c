/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pre-pass read-only unaligned buffer hoisting for Vulkan 1.3 render passes.
 * Replays the render encoder stream before vkCmdBeginRendering, identifies
 * provably read-only unaligned storage/uniform bindings whose backing buffers
 * have pending GPU writes or device-local storage, and batches GPU-side
 * vkCmdCopyBuffer copies into slot->staging_buf with a single synchronization2
 * barrier so draw-time descriptor resolution hits slot->align_cache with zero
 * CPU fence drains.
 */
#define _GNU_SOURCE

#include "vk_commit_internal.h"

typedef struct {
  ptrdiff_t bidx;
  uint64_t req_align;
  uint64_t raw_off;
  uint64_t win_start;
  uint64_t win_len;
  uint64_t eff_align;
} rp_hoist_cand_t;

static bool bidx_in_list(const ptrdiff_t *list, uint32_t cnt, ptrdiff_t v) {
  for (uint32_t i = 0u; i < cnt; i++) {
    if (list[i] == v) return true;
  }
  return false;
}

static void add_unique_bidx(ptrdiff_t *list, uint32_t *cnt, uint32_t cap, ptrdiff_t v) {
  if (v < 0 || *cnt >= cap || bidx_in_list(list, *cnt, v)) return;
  list[(*cnt)++] = v;
}

static bool compute_align_window(uint64_t buf_len,
                                 uint64_t raw_off,
                                 uint64_t req_align,
                                 uint64_t stage_align,
                                 uint64_t *out_start,
                                 uint64_t *out_len,
                                 uint64_t *out_eff_align) {
  if (req_align < 2ULL || (req_align & (req_align - 1ULL)) != 0ULL ||
      req_align > KIDO_VK_ALIGN_WIN_STEP || raw_off >= buf_len) {
    return false;
  }
  uint64_t eff = (stage_align > req_align) ? stage_align : req_align;
  if (eff == 0ULL || (eff & (eff - 1ULL)) != 0ULL) return false;
  uint64_t rem = raw_off & (req_align - 1ULL);
  if (rem == 0ULL) return false;
  uint64_t aligned_base = raw_off - rem;
  uint64_t block_base = (aligned_base / KIDO_VK_ALIGN_WIN_STEP) * KIDO_VK_ALIGN_WIN_STEP;
  uint64_t win_start = block_base + rem;
  if (win_start >= buf_len || raw_off < win_start) return false;
  uint64_t avail = buf_len - win_start;
  uint64_t win_len = (avail < KIDO_VK_ALIGN_WIN_MAX) ? avail : KIDO_VK_ALIGN_WIN_MAX;
  if (raw_off - win_start >= win_len) return false;
  *out_start = win_start;
  *out_len = win_len;
  *out_eff_align = eff;
  return true;
}

bool vk_rp_hoist_readonly_unaligned(vk_commit_ctx_t *ctx, size_t next_pos) {
  worker_t *w = ctx->w;
  const struct kmtl_req_hdr *req = ctx->req;
  const uint8_t *stream = ctx->stream;
  uint32_t stream_len = ctx->stream_len;
  vk_cmd_slot_t *slot = ctx->slot;

  uint64_t min_ubo = w->props.limits.minUniformBufferOffsetAlignment;
  if (w->staging_align <= 1ULL && min_ubo <= 1ULL) return true;

  /* Fast exit: skip stream replay when no buffer in this command buffer requires GPU hoisting. */
  bool any_hoist_eligible = false;
  for (size_t ti = 0u; ti < slot->n_touched; ti++) {
    size_t tidx = slot->touched_idx[ti];
    if (tidx >= w->buffers_cap) continue;
    const vk_buffer_t *vb = &w->buffers[tidx];
    if (!vb->active || vb->buffer == VK_NULL_HANDLE || vb->needs_clear) continue;
    bool cur_epoch_write = (vb->sync.epoch == w->sync_epoch && vb->sync.write_stage != 0ULL);
    if (vb->inflight_write_refs > 0u || vb->gpu_dirty || cur_epoch_write ||
        buf_cpu_read_ptr(w, vb) == NULL) {
      any_hoist_eligible = true;
      break;
    }
  }
  if (!any_hoist_eligible) return true;

  /* Pass 1: replay [next_pos, END_ENCODER) to find every buffer written in this pass. */
  ptrdiff_t written_bidxs[128];
  uint32_t n_written = 0u;
  bool write_list_overflow = false;
  {
    vk_render_pipeline_t *cur_rpso = NULL;
    ptrdiff_t bidx[2][KMTL_MAX_BUFFER_SLOTS];
    bool is_bytes[2][KMTL_MAX_BUFFER_SLOTS];
    for (uint32_t s = 0u; s < 2u; s++) {
      for (uint32_t i = 0u; i < KMTL_MAX_BUFFER_SLOTS; i++) {
        bidx[s][i] = -1;
        is_bytes[s][i] = false;
      }
    }
    size_t scan = next_pos;
    while (scan < stream_len) {
      struct kmtl_cmd_hdr sh;
      memcpy(&sh, stream + scan, sizeof(sh));
      const uint8_t *srec = stream + scan;
      scan += sh.size;
      if (sh.op == KMTL_CMD_END_ENCODER) break;
      if (sh.op == KMTL_CMD_SET_RENDER_PIPELINE) {
        struct kmtl_cmd_set_state c;
        memcpy(&c, srec, sizeof(c));
        cur_rpso = find_render_pipeline(w, c.state_handle, req->client_id);
      } else if (sh.op == KMTL_CMD_SET_VERTEX_BUFFER || sh.op == KMTL_CMD_SET_FRAGMENT_BUFFER) {
        struct kmtl_cmd_set_buffer c;
        memcpy(&c, srec, sizeof(c));
        uint32_t st = (sh.op == KMTL_CMD_SET_FRAGMENT_BUFFER) ? 1u : 0u;
        if (c.index < KMTL_MAX_BUFFER_SLOTS) {
          is_bytes[st][c.index] = false;
          bidx[st][c.index] = c.buf_handle ? find_buffer_idx(w, c.buf_handle, req->client_id) : -1;
        }
      } else if (sh.op == KMTL_CMD_SET_VERTEX_BYTES || sh.op == KMTL_CMD_SET_FRAGMENT_BYTES) {
        struct kmtl_cmd_set_bytes c;
        memcpy(&c, srec, sizeof(c));
        uint32_t st = (sh.op == KMTL_CMD_SET_FRAGMENT_BYTES) ? 1u : 0u;
        if (c.index < KMTL_MAX_BUFFER_SLOTS) {
          bidx[st][c.index] = -1;
          is_bytes[st][c.index] = true;
        }
      } else if (sh.op == KMTL_CMD_SET_VISIBILITY_RESULT_MODE) {
        struct kmtl_cmd_set_visibility_mode c;
        memcpy(&c, srec, sizeof(c));
        if (c.buf_handle != 0ULL) {
          ptrdiff_t vb = find_buffer_idx(w, c.buf_handle, req->client_id);
          if (n_written >= 128u) write_list_overflow = true;
          else add_unique_bidx(written_bidxs, &n_written, 128u, vb);
        }
      } else if (sh.op == KMTL_CMD_DRAW_PRIMITIVES || sh.op == KMTL_CMD_DRAW_INDEXED_PRIMITIVES ||
                 sh.op == KMTL_CMD_DRAW_PRIMITIVES_INDIRECT ||
                 sh.op == KMTL_CMD_DRAW_INDEXED_PRIMITIVES_INDIRECT) {
        if (!cur_rpso) { write_list_overflow = true; break; }
        for (uint32_t st = 0u; st < 2u; st++) {
          if (st == 1u && !cur_rpso->has_frag) continue;
          const kido_spv_info_t *spv = (st == 0u) ? &cur_rpso->vtx_spv : &cur_rpso->frag_spv;
          for (uint32_t bi = 0u; bi < spv->num_bindings; bi++) {
            const kido_spv_binding_t *bd = &spv->bindings[bi];
            if (bd->set != st || bd->binding >= KMTL_MAX_BUFFER_SLOTS) continue;
            if (bd->desc_type != VK_DESCRIPTOR_TYPE_STORAGE_BUFFER) continue;
            if (!bd->readonly && !is_bytes[st][bd->binding] && bidx[st][bd->binding] >= 0) {
              if (n_written >= 128u) write_list_overflow = true;
              else add_unique_bidx(written_bidxs, &n_written, 128u, bidx[st][bd->binding]);
            }
          }
        }
      }
    }
  }
  if (write_list_overflow) return true;

  /* Pass 2: collect unique provably read-only unaligned windows needed by draws in this pass. */
  rp_hoist_cand_t cands[KIDO_VK_ALIGN_CACHE_CAP];
  uint32_t n_cands = 0u;
  uint64_t total_hoist_bytes = 0ULL;
  uint64_t set_bytes_total = 0ULL;
  {
    vk_render_pipeline_t *cur_rpso = NULL;
    ptrdiff_t bidx[2][KMTL_MAX_BUFFER_SLOTS];
    uint64_t boff[2][KMTL_MAX_BUFFER_SLOTS];
    bool is_bytes[2][KMTL_MAX_BUFFER_SLOTS];
    for (uint32_t s = 0u; s < 2u; s++) {
      for (uint32_t i = 0u; i < KMTL_MAX_BUFFER_SLOTS; i++) {
        bidx[s][i] = -1;
        boff[s][i] = 0ULL;
        is_bytes[s][i] = false;
      }
    }
    size_t scan = next_pos;
    while (scan < stream_len) {
      struct kmtl_cmd_hdr sh;
      memcpy(&sh, stream + scan, sizeof(sh));
      const uint8_t *srec = stream + scan;
      scan += sh.size;
      if (sh.op == KMTL_CMD_END_ENCODER) break;
      if (sh.op == KMTL_CMD_SET_RENDER_PIPELINE) {
        struct kmtl_cmd_set_state c;
        memcpy(&c, srec, sizeof(c));
        cur_rpso = find_render_pipeline(w, c.state_handle, req->client_id);
      } else if (sh.op == KMTL_CMD_SET_VERTEX_BUFFER || sh.op == KMTL_CMD_SET_FRAGMENT_BUFFER) {
        struct kmtl_cmd_set_buffer c;
        memcpy(&c, srec, sizeof(c));
        uint32_t st = (sh.op == KMTL_CMD_SET_FRAGMENT_BUFFER) ? 1u : 0u;
        if (c.index < KMTL_MAX_BUFFER_SLOTS) {
          is_bytes[st][c.index] = false;
          bidx[st][c.index] = c.buf_handle ? find_buffer_idx(w, c.buf_handle, req->client_id) : -1;
          boff[st][c.index] = c.offset;
        }
      } else if (sh.op == KMTL_CMD_SET_VERTEX_BUFFER_OFFSET ||
                 sh.op == KMTL_CMD_SET_FRAGMENT_BUFFER_OFFSET) {
        struct kmtl_cmd_set_buffer_offset c;
        memcpy(&c, srec, sizeof(c));
        uint32_t st = (sh.op == KMTL_CMD_SET_FRAGMENT_BUFFER_OFFSET) ? 1u : 0u;
        if (c.index < KMTL_MAX_BUFFER_SLOTS) boff[st][c.index] = c.offset;
      } else if (sh.op == KMTL_CMD_SET_VERTEX_BYTES || sh.op == KMTL_CMD_SET_FRAGMENT_BYTES) {
        struct kmtl_cmd_set_bytes c;
        memcpy(&c, srec, sizeof(c));
        uint32_t st = (sh.op == KMTL_CMD_SET_FRAGMENT_BYTES) ? 1u : 0u;
        if (c.index < KMTL_MAX_BUFFER_SLOTS) {
          bidx[st][c.index] = -1;
          boff[st][c.index] = 0ULL;
          is_bytes[st][c.index] = true;
        }
        uint64_t next_sb = align_up(set_bytes_total, ctx->g_bytes_align);
        if (next_sb <= UINT64_MAX - c.length) set_bytes_total = next_sb + c.length;
      } else if (sh.op == KMTL_CMD_DRAW_PRIMITIVES || sh.op == KMTL_CMD_DRAW_INDEXED_PRIMITIVES ||
                 sh.op == KMTL_CMD_DRAW_PRIMITIVES_INDIRECT ||
                 sh.op == KMTL_CMD_DRAW_INDEXED_PRIMITIVES_INDIRECT) {
        if (!cur_rpso) continue;
        for (uint32_t st = 0u; st < 2u; st++) {
          if (st == 1u && !cur_rpso->has_frag) continue;
          const kido_spv_info_t *spv = (st == 0u) ? &cur_rpso->vtx_spv : &cur_rpso->frag_spv;
          bool is_bin = (st == 0u) ? cur_rpso->vtx_is_binary : cur_rpso->frag_is_binary;
          bool has_imm = (st == 0u) ? (cur_rpso->vtx_immediate_size > 0u) : false;
          for (uint32_t bi = 0u; bi < spv->num_bindings; bi++) {
            const kido_spv_binding_t *bd = &spv->bindings[bi];
            if (bd->set != st || bd->binding >= KMTL_MAX_BUFFER_SLOTS) continue;
            if (bd->desc_type != VK_DESCRIPTOR_TYPE_STORAGE_BUFFER &&
                bd->desc_type != VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER) {
              continue;
            }
            if (!bd->readonly && bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER) continue;
            if (is_bytes[st][bd->binding]) continue;
            ptrdiff_t bi_idx = bidx[st][bd->binding];
            if (bi_idx < 0 || (size_t)bi_idx >= w->buffers_cap) continue;
            if (bidx_in_list(written_bidxs, n_written, bi_idx)) continue;
            const vk_buffer_t *vb = &w->buffers[bi_idx];
            if (!vb->active || vb->buffer == VK_NULL_HANDLE || vb->needs_clear) continue;
            if (vb->inflight_write_refs == 0u && !vb->gpu_dirty &&
                !(vb->sync.epoch == w->sync_epoch && vb->sync.write_stage != 0ULL) &&
                buf_cpu_read_ptr(w, vb) != NULL) {
              continue;
            }
            uint64_t req_align = (bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER)
                                     ? min_ubo
                                     : w->staging_align;
            if (req_align <= 1ULL) continue;
            if (kido_vk_uses_ptr_pc_subalign(is_bin, spv->has_push_constants, has_imm,
                                             bd->desc_type, bd->binding, w->staging_align)) {
              continue;
            }
            uint64_t raw_off = boff[st][bd->binding];
            if ((raw_off % req_align) == 0ULL) continue;
            uint64_t wstart = 0ULL, wlen = 0ULL, eff = 0ULL;
            if (!compute_align_window(vb->aligned_len, raw_off, req_align, w->staging_align,
                                      &wstart, &wlen, &eff)) {
              continue;
            }
            bool dup = false;
            for (uint32_t ci = 0u; ci < n_cands; ci++) {
              if (cands[ci].bidx == bi_idx && cands[ci].req_align == req_align &&
                  cands[ci].win_start == wstart && cands[ci].win_len == wlen) {
                dup = true;
                break;
              }
            }
            if (dup || n_cands >= KIDO_VK_ALIGN_CACHE_CAP) continue;
            if (wlen > UINT64_MAX - eff || total_hoist_bytes > UINT64_MAX - (wlen + eff)) continue;
            cands[n_cands++] = (rp_hoist_cand_t){
                .bidx = bi_idx,
                .req_align = req_align,
                .raw_off = raw_off,
                .win_start = wstart,
                .win_len = wlen,
                .eff_align = eff,
            };
            total_hoist_bytes += wlen + eff;
          }
        }
      }
    }
  }
  if (n_cands == 0u) return true;

  /* Ensure exact staging budget fits (hoist windows + alignment gap + pass setBytes). */
  uint64_t post_hoist_fresh = align_up(total_hoist_bytes, ctx->g_bytes_align);
  if (post_hoist_fresh < total_hoist_bytes || post_hoist_fresh > UINT64_MAX - set_bytes_total) {
    return true;
  }
  uint64_t req_fresh = post_hoist_fresh + set_bytes_total;
  if (req_fresh > w->slot_staging_bytes) return true; /* Fall back safely if pass exceeds slab. */

  bool need_flush = (ctx->staging_cursor >= w->slot_staging_bytes / 2u ||
                     slot->align_cache.count + n_cands > KIDO_VK_ALIGN_CACHE_CAP);
  if (!need_flush) {
    if (ctx->staging_cursor > UINT64_MAX - total_hoist_bytes) {
      need_flush = true;
    } else {
      uint64_t post_hoist_cur = align_up(ctx->staging_cursor + total_hoist_bytes, ctx->g_bytes_align);
      if (post_hoist_cur < ctx->staging_cursor + total_hoist_bytes ||
          post_hoist_cur > UINT64_MAX - set_bytes_total ||
          post_hoist_cur + set_bytes_total > w->slot_staging_bytes) {
        need_flush = true;
      }
    }
  }
  if (need_flush) {
    if (ctx->any_gpu_cmd) {
      if (!vk_commit_flush_chunk_async(ctx)) {
        ctx->bad = true;
        ctx->gpu_fatal = true;
        ctx->bad_reason = "pre-pass unaligned buffer hoist chunk flush failed";
        return false;
      }
      slot = ctx->slot;
    } else {
      ctx->staging_cursor = 0ULL;
      kido_vk_align_cache_reset(&slot->align_cache);
      sb_cache_reset(&ctx->sb_cache);
      ctx->bound_bytes_cached_mask = 0u;
      ctx->bound_bytes_ro_mask = 0u;
    }
  }

  if (!slot_ensure_staging(w, slot)) return true;

  /* Emit ONE pre-copy barrier batch covering both same-CB and cross-CB prior GPU writes. */
  vk_barrier_batch_t pre_bb;
  vk_barrier_batch_init(&pre_bb);
  for (uint32_t i = 0u; i < n_cands; i++) {
    vk_buffer_t *vb = &w->buffers[cands[i].bidx];
    vk_barrier_buf_access(w, ctx->cmd_buf, &pre_bb, vb, VK_PIPELINE_STAGE_2_COPY_BIT,
                          VK_ACCESS_2_TRANSFER_READ_BIT, false, ctx->cur_enc_id, false);
    if (vb->inflight_write_refs > 0u || vb->gpu_dirty) {
      if (pre_bb.n_buf == KMTL_BARRIER_BATCH_CAP) vk_barrier_batch_flush(w, ctx->cmd_buf, &pre_bb);
      pre_bb.buf[pre_bb.n_buf++] = (VkBufferMemoryBarrier2){
          .sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER_2,
          .srcStageMask = VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT,
          .srcAccessMask = VK_ACCESS_2_MEMORY_WRITE_BIT,
          .dstStageMask = VK_PIPELINE_STAGE_2_COPY_BIT,
          .dstAccessMask = VK_ACCESS_2_TRANSFER_READ_BIT,
          .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .buffer = vb->buffer,
          .offset = cands[i].win_start,
          .size = cands[i].win_len,
      };
    }
  }
  vk_barrier_batch_flush(w, ctx->cmd_buf, &pre_bb);

  /* Batch GPU-side copies into slot->staging_buf and populate slot->align_cache. */
  uint64_t min_dst = UINT64_MAX;
  uint64_t max_end = 0ULL;
  uint32_t copied = 0u;
  for (uint32_t i = 0u; i < n_cands; i++) {
    vk_buffer_t *vb = &w->buffers[cands[i].bidx];
    kido_vk_align_result_t ar;
    if (!kido_vk_align_cache_resolve(&slot->align_cache, vb->handle, vb->aligned_len,
                                     cands[i].raw_off, cands[i].req_align, w->staging_align,
                                     &ctx->staging_cursor, w->slot_staging_bytes, &ar)) {
      continue;
    }
    if (!ar.need_copy) continue;
    VkBufferCopy region = {
        .srcOffset = ar.copy_src_off,
        .dstOffset = ar.copy_dst_off,
        .size = ar.copy_len,
    };
    vkCmdCopyBuffer(ctx->cmd_buf, vb->buffer, slot->staging_buf, 1u, &region);
    slot_note_staging_write(slot, ctx->staging_cursor);
    if (ar.copy_dst_off < min_dst) min_dst = ar.copy_dst_off;
    if (ar.copy_dst_off + ar.copy_len > max_end) max_end = ar.copy_dst_off + ar.copy_len;
    copied++;
    ctx->any_gpu_cmd = true;
  }

  /* Emit ONE post-copy barrier making all hoisted staging slices visible to VS/FS. */
  if (copied > 0u && max_end > min_dst) {
    uint64_t span = max_end - min_dst;
    if (w->has_sync2 && w->pfn_cmd_pipeline_barrier2) {
      VkBufferMemoryBarrier2 post = {
          .sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER_2,
          .srcStageMask = VK_PIPELINE_STAGE_2_COPY_BIT,
          .srcAccessMask = VK_ACCESS_2_TRANSFER_WRITE_BIT,
          .dstStageMask = VK_PIPELINE_STAGE_2_VERTEX_SHADER_BIT |
                          VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT |
                          VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT,
          .dstAccessMask = VK_ACCESS_2_SHADER_READ_BIT | VK_ACCESS_2_UNIFORM_READ_BIT,
          .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .buffer = slot->staging_buf,
          .offset = min_dst,
          .size = span,
      };
      VkDependencyInfo dep = {
          .sType = VK_STRUCTURE_TYPE_DEPENDENCY_INFO,
          .bufferMemoryBarrierCount = 1u,
          .pBufferMemoryBarriers = &post,
      };
      w->pfn_cmd_pipeline_barrier2(ctx->cmd_buf, &dep);
    } else {
      VkBufferMemoryBarrier post = {
          .sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER,
          .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
          .dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_UNIFORM_READ_BIT,
          .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
          .buffer = slot->staging_buf,
          .offset = min_dst,
          .size = span,
      };
      vkCmdPipelineBarrier(ctx->cmd_buf, VK_PIPELINE_STAGE_TRANSFER_BIT,
                           VK_PIPELINE_STAGE_VERTEX_SHADER_BIT |
                               VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT |
                               VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                           0u, 0u, NULL, 1u, &post, 0u, NULL);
    }
  }
  return true;
}
