/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_commit_internal.h"

bool vk_commit_validate_stream(vk_commit_ctx_t *ctx) {
  worker_t *w = ctx->w;
  const struct kmtl_req_hdr *req = ctx->req;
  const uint8_t *stream = ctx->stream;
  uint32_t stream_len = ctx->stream_len;
  vk_cmd_slot_t *slot = ctx->slot;
  uint64_t touch_gen = ctx->touch_gen;
  uint64_t g_bytes_align = ctx->g_bytes_align;

  bool bad = false;
  int32_t bad_status = KMTL_ERR_INVAL;
  const char *bad_reason = "invalid command stream";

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

  #define TOUCH_DS_IDX(DIDX)                                                \
    do {                                                                    \
      size_t didx_ = (DIDX);                                                \
      if (didx_ >= w->depth_stencils_cap || !w->depth_stencils[didx_].active) { \
        bad = true;                                                         \
        bad_reason = "depth-stencil slot index out of range";               \
        break;                                                              \
      }                                                                     \
      vk_depth_stencil_t *td_ = &w->depth_stencils[didx_];                  \
      if (td_->last_touch_gen != touch_gen) {                               \
        if (!slot_push_size(&slot->used_ds_idx, &slot->n_used_ds,           \
                            &slot->cap_used_ds, didx_)) {                   \
          bad = true;                                                       \
          bad_status = KMTL_ERR_NOMEM;                                      \
          bad_reason = "host OOM tracking command buffer depth-stencils";   \
        } else {                                                            \
          td_->last_touch_gen = touch_gen;                                  \
        }                                                                   \
      }                                                                     \
    } while (0)

  /* Pass 1: Validate full stream and collect touched resources with zero GPU side effects. */
  bool in_comp = false, in_blit = false, in_render = false, in_accel = false;
  bool seen_present = false;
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
  uint32_t bound_bytes_mask = 0u;
  uint32_t bound_bytes_len[KMTL_MAX_BUFFER_SLOTS] = {0};
  uint32_t tg_mem_lengths[KMTL_MAX_BUFFER_SLOTS] = {0};
  uint64_t total_tg_mem = 0ULL;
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
      bound_bytes_mask = 0u;
      memset(bound_bytes_len, 0, sizeof(bound_bytes_len));
      memset(tg_mem_lengths, 0, sizeof(tg_mem_lengths));
      total_tg_mem = 0ULL;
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
          if (vk_buf_needs_staging_host_access(&w->buffers[ib])) {
            uint32_t min_stride = (c.desc.instance_desc_type == KMTL_AS_INST_DESC_DEFAULT)
                                      ? KMTL_AS_INST_DESC_DEFAULT_BYTES
                                      : ((c.desc.instance_desc_type == KMTL_AS_INST_DESC_USER_ID)
                                             ? KMTL_AS_INST_DESC_USER_ID_BYTES
                                             : 0u);
            uint32_t stride = c.desc.instance_stride ? c.desc.instance_stride : min_stride;
            if (min_stride == 0u || stride < min_stride ||
                (uint64_t)(c.desc.instance_count - 1u) > UINT64_MAX / (uint64_t)stride) {
              bad = true;
              bad_reason = "invalid private TLAS instance descriptor stride";
              break;
            }
            uint64_t need = (uint64_t)(c.desc.instance_count - 1u) * (uint64_t)stride +
                            (uint64_t)min_stride;
            if (need > ib_len - c.desc.instance_buf_offset || need > (256ULL << 20) ||
                !w->xfer_staging_ptr || w->slot_staging_bytes == 0ULL) {
              bad = true;
              bad_reason = "private TLAS instance descriptor buffer exceeds readback limits";
              break;
            }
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
      bound_bytes_mask &= ~(1u << c.index);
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
      bound_bytes_mask |= (1u << c.index);
      bound_bytes_len[c.index] = c.length;
      uint64_t active_stage = 0;
      for (uint32_t bm = bound_bytes_mask; bm != 0u; bm &= (bm - 1u)) {
        uint32_t s = (uint32_t)__builtin_ctz(bm);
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
      uint64_t aligned_tg = align_up((uint64_t)c.length, 16ULL);
      if (c.index >= KMTL_MAX_BUFFER_SLOTS ||
          (c.length > 0u && aligned_tg == 0ULL) ||
          aligned_tg > (uint64_t)w->props.limits.maxComputeSharedMemorySize) {
        bad = true;
        break;
      }
      uint64_t prev_tg = (uint64_t)tg_mem_lengths[c.index];
      uint64_t base_tg = total_tg_mem - prev_tg;
      if (aligned_tg > UINT64_MAX - base_tg ||
          base_tg + aligned_tg > (uint64_t)w->props.limits.maxComputeSharedMemorySize) {
        bad = true;
        break;
      }
      tg_mem_lengths[c.index] = (uint32_t)aligned_tg;
      total_tg_mem = base_tg + aligned_tg;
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
      uint32_t covered_buf_ = 0u;                                                           \
      uint32_t covered_tex_ = 0u;                                                           \
      uint32_t covered_samp_ = 0u;                                                          \
      for (uint32_t bi_ = 0; bi_ < cp_->spv_info.num_bindings && !bad; bi_++) {             \
        const kido_spv_binding_t *bd_ = &cp_->spv_info.bindings[bi_];                     \
        if (bd_->set != 0u) continue;                                                       \
        if (bd_->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER ||                          \
            bd_->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER) {                          \
          if (bd_->binding >= KMTL_MAX_BUFFER_SLOTS) { bad = true; break; }                 \
          uint32_t s_ = bd_->binding;                                                       \
          covered_buf_ |= (1u << s_);                                                       \
          if (bound_is_bytes[s_]) continue;                                                 \
          if (bound_buf_idx[s_] < 0) {                                                      \
            bad = true;                                                                     \
            bad_reason = "missing buffer binding for compute kernel";                       \
            break;                                                                          \
          }                                                                                 \
          uint64_t ralign_ = (bd_->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER)          \
                                 ? w->props.limits.minUniformBufferOffsetAlignment          \
                                 : w->staging_align;                                        \
          bool is_wr_ = !bd_->readonly || ((cp_->readonly_mask & (1u << s_)) == 0u);        \
          if (ralign_ > 1u && (bound_off[s_] % ralign_) != 0) {                             \
            if (!cp_->is_binary || bd_->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER ||   \
                s_ >= 16u) {                                                                \
              bad = true;                                                                   \
              bad_reason = "unaligned buffer offset for compute kernel";                    \
              break;                                                                        \
            }                                                                               \
            bool uses_ptr_pc_ = kido_vk_uses_ptr_pc_subalign(                               \
                cp_->is_binary, cp_->spv_info.has_push_constants, cp_->immediate_size > 0u, \
                bd_->desc_type, s_, w->staging_align);                                      \
            if (!uses_ptr_pc_) {                                                            \
              vk_buffer_t *ub_ = &w->buffers[bound_buf_idx[s_]];                            \
              bool written_now_ = (ub_->last_touch_gen == touch_gen &&                      \
                                   slot->touched_written[ub_->last_touch_pos]);             \
              if (written_now_ || is_wr_ ||                                                 \
                  (vk_buf_needs_staging_host_access(ub_) &&                                 \
                   (!w->xfer_staging_ptr || w->slot_staging_bytes == 0ULL))) {              \
                bad = true;                                                                 \
                bad_reason = "unaligned staged buffer offset requires read-only idle buffer"; \
                break;                                                                      \
              }                                                                             \
            }                                                                               \
          }                                                                                 \
          TOUCH_BUF_IDX((size_t)bound_buf_idx[s_], is_wr_);                                 \
        } else if (bd_->desc_type == VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE ||                    \
                   bd_->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE) {                    \
          if (bd_->binding < KMTL_VK_TEX_BINDING_BASE ||                                    \
              bd_->binding >= KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {        \
            bad = true; break;                                                              \
          }                                                                                 \
          uint32_t tslot_ = bd_->binding - KMTL_VK_TEX_BINDING_BASE;                        \
          covered_tex_ |= (1u << tslot_);                                                   \
          if (comp_tex_idx[tslot_] < 0) {                                                   \
            bad = true;                                                                     \
            bad_reason = "missing texture binding for compute kernel";                      \
            break;                                                                          \
          }                                                                                 \
          if (bd_->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE &&                         \
              w->textures[comp_tex_idx[tslot_]].a8_over_r8_view) {                          \
            bad = true;                                                                     \
            bad_reason = "A8-over-R8 texture view cannot be bound as a storage image";      \
            break;                                                                          \
          }                                                                                 \
          if (bd_->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE &&                         \
              (w->textures[comp_tex_idx[tslot_]].sw_astc_mtl_fmt != 0u ||                   \
               w->textures[comp_tex_idx[tslot_]].sw_bc_mtl_fmt != 0u)) {                    \
            bad = true;                                                                     \
            bad_reason = "compressed fallback texture cannot bind as storage image";        \
            break;                                                                          \
          }                                                                                 \
          TOUCH_TEX_IDX((size_t)comp_tex_idx[tslot_]);                                      \
        } else if (bd_->desc_type == VK_DESCRIPTOR_TYPE_SAMPLER) {                          \
          if (bd_->binding < KMTL_VK_SAMP_BINDING_BASE ||                                   \
              bd_->binding >= KMTL_VK_SAMP_BINDING_BASE + KMTL_VK_MAX_GFX_SAMPLERS) {       \
            bad = true; break;                                                              \
          }                                                                                 \
          uint32_t sslot_ = bd_->binding - KMTL_VK_SAMP_BINDING_BASE;                       \
          covered_samp_ |= (1u << sslot_);                                                  \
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
          covered_tex_ |= (1u << tslot_);                                                   \
          covered_samp_ |= (1u << tslot_);                                                  \
          TOUCH_TEX_IDX((size_t)comp_tex_idx[tslot_]);                                      \
          TOUCH_SAMP_IDX((size_t)comp_samp_idx[tslot_]);                                    \
        } else if (bd_->desc_type == VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR) {       \
          if (!w->has_raytracing || bd_->binding >= KMTL_MAX_BUFFER_SLOTS ||                \
              comp_accel_idx[bd_->binding] < 0) {                                           \
            bad = true;                                                                     \
            bad_reason = "missing acceleration structure binding for compute kernel";       \
            break;                                                                          \
          }                                                                                 \
          size_t aidx_use_ = (size_t)comp_accel_idx[bd_->binding];                          \
          TOUCH_AS_IDX(aidx_use_);                                                          \
          if (!bad && aidx_use_ < w->accel_structs_cap &&                                   \
              w->accel_structs[aidx_use_].kind == KMTL_AS_KIND_TOP &&                       \
              w->accel_structs[aidx_use_].tlas_blas_idx != NULL) {                          \
            for (uint32_t bi_ = 0u; bi_ < w->accel_structs[aidx_use_].tlas_blas_cnt && !bad; \
                 bi_++) {                                                                   \
              TOUCH_AS_IDX(w->accel_structs[aidx_use_].tlas_blas_idx[bi_]);                 \
            }                                                                               \
          }                                                                                 \
        }                                                                                   \
      }                                                                                     \
      for (uint32_t bm_ = ((cp_->binding_mask | cp_->spv_info.buf_mask[0]) &                \
                           KMTL_VALID_BUF_SLOT_MASK) & ~covered_buf_;                       \
           bm_ != 0u && !bad; bm_ &= (bm_ - 1u)) {                                          \
        uint32_t s_ = (uint32_t)__builtin_ctz(bm_);                                         \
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
      for (uint32_t tm_ = cp_->spv_info.tex_mask[0] & ~covered_tex_;                        \
           tm_ != 0u && !bad; tm_ &= (tm_ - 1u)) {                                          \
        uint32_t t_ = (uint32_t)__builtin_ctz(tm_);                                         \
        if (comp_tex_idx[t_] < 0) {                                                         \
          bad = true;                                                                       \
          bad_reason = "missing texture binding for compute kernel";                        \
          break;                                                                            \
        }                                                                                   \
        TOUCH_TEX_IDX((size_t)comp_tex_idx[t_]);                                            \
      }                                                                                     \
      for (uint32_t sm_ = cp_->spv_info.samp_mask[0] & ~covered_samp_;                      \
           sm_ != 0u && !bad; sm_ &= (sm_ - 1u)) {                                          \
        uint32_t s_ = (uint32_t)__builtin_ctz(sm_);                                         \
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
          bool has_imm_src_ = (buf_cpu_read_ptr(w, ib_) != NULL);                           \
          if (!has_imm_src_ || ib_->gpu_dirty || ib_->inflight_write_refs > 0 ||            \
              ib_->deferred_write_refs > 0 ||                                               \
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
          c.size > w->buffers[didx].aligned_len - c.dst_offset ||
          (c.src_handle == c.dst_handle && c.size > 0ULL &&
           c.src_offset < c.dst_offset + c.size && c.dst_offset < c.src_offset + c.size)) {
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
      if ((c.hdr.flags & KMTL_BLIT_FILL_FLAG_VRAM_ZEROIZE) != 0u &&
          vk_buf_is_guest_dmabuf(&w->buffers[didx])) {
        bad = true;
        bad_status = KMTL_ERR_PERM;
        bad_reason = "refusing VRAM zeroize on guest-dmabuf buffer";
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
      if ((st->sw_bc_mtl_fmt != 0u) != (dt->sw_bc_mtl_fmt != 0u) ||
          (st->sw_astc_mtl_fmt != 0u) != (dt->sw_astc_mtl_fmt != 0u)) {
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
      } else if (st->sw_astc_mtl_fmt != 0u) {
        if (!kido_astc_formats_view_compatible(st->sw_astc_mtl_fmt, dt->sw_astc_mtl_fmt) ||
            !kido_vk_map_pixel_format(st->sw_astc_mtl_fmt, false, &st_log) ||
            !kido_vk_map_pixel_format(dt->sw_astc_mtl_fmt, false, &dt_log)) {
          bad = true;
          bad_reason = "incompatible software-ASTC texture-to-texture copy format";
          break;
        }
      }
      if (st->sample_count != dt->sample_count ||
          st_log.aspect_mask != dt_log.aspect_mask ||
          st_log.block_bytes != dt_log.block_bytes ||
          st_log.is_a8_swizzle != dt_log.is_a8_swizzle ||
          kido_vk_backing_block_bytes(&st_log) != kido_vk_backing_block_bytes(&dt_log) ||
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
          w->textures[tidx].sw_astc_mtl_fmt != 0u ||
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
      if (in_comp || in_blit || in_render || in_accel ||
          hdr.size < sizeof(struct kmtl_cmd_begin_render_pass)) {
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
            t->pixfmt.is_ycbcr_2p || t->sw_bc_mtl_fmt != 0u || t->sw_astc_mtl_fmt != 0u ||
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
                rt->pixfmt.is_a8_swizzle != t->pixfmt.is_a8_swizzle ||
                rt->pixfmt.is_compressed || rt->sw_bc_mtl_fmt != 0u || rt->sw_astc_mtl_fmt != 0u ||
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
      if (!bad && rp.depth.tex_handle != 0 && rp.stencil.tex_handle != 0) {
        ptrdiff_t dtidx = find_texture_idx(w, rp.depth.tex_handle, req->client_id);
        ptrdiff_t stidx = find_texture_idx(w, rp.stencil.tex_handle, req->client_id);
        if (dtidx >= 0 && stidx >= 0 &&
            (w->textures[dtidx].backing != w->textures[stidx].backing ||
             w->textures[dtidx].base_level + rp.depth.level !=
                 w->textures[stidx].base_level + rp.stencil.level ||
             w->textures[dtidx].base_slice + rp.depth.slice !=
                 w->textures[stidx].base_slice + rp.stencil.slice ||
             rp.depth.depth_plane != rp.stencil.depth_plane)) {
          bad = true;
          bad_status = KMTL_ERR_UNSUPP;
          bad_reason = "separate depth and stencil attachments unsupported on Vulkan";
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
      if (c.state_handle != 0) {
        ptrdiff_t didx = find_depth_stencil_idx(w, c.state_handle, req->client_id);
        if (didx < 0) {
          bad = true;
          bad_reason = "unknown depth-stencil handle";
        } else {
          TOUCH_DS_IDX((size_t)didx);
        }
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
            if (req_align > 1u && (r_buf_off[st][s] % req_align) != 0) {
              if (!stage_bin[st] || bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER || s >= 16u) {
                bad = true;
                bad_reason = "unaligned shader buffer offset for draw";
                break;
              }
              bool stage_imm = (st == 0u && rpso->vtx_immediate_size > 0u);
              bool uses_ptr_pc = kido_vk_uses_ptr_pc_subalign(
                  stage_bin[st], spv->has_push_constants, stage_imm,
                  bd->desc_type, s, w->staging_align);
              if (!uses_ptr_pc) {
                vk_buffer_t *ub = &w->buffers[r_buf_idx[st][s]];
                bool written_now = (ub->last_touch_gen == touch_gen &&
                                    slot->touched_written[ub->last_touch_pos]);
                if (written_now || !bd->readonly ||
                    (vk_buf_needs_staging_host_access(ub) &&
                     (!w->xfer_staging_ptr || w->slot_staging_bytes == 0ULL))) {
                  bad = true;
                  bad_reason = "unaligned staged buffer offset requires read-only idle buffer";
                  break;
                }
              }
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
            if (bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE &&
                w->textures[r_tex_idx[st][tslot]].a8_over_r8_view) {
              bad = true;
              bad_reason = "A8-over-R8 texture view cannot be bound as a storage image";
              break;
            }
            if (bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE &&
                (w->textures[r_tex_idx[st][tslot]].sw_astc_mtl_fmt != 0u ||
                 w->textures[r_tex_idx[st][tslot]].sw_bc_mtl_fmt != 0u)) {
              bad = true;
              bad_reason = "compressed fallback texture cannot bind as storage image";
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
          bool has_imm_src = (buf_cpu_read_ptr(w, ib) != NULL);
          if (!has_imm_src || ib->gpu_dirty || ib->inflight_write_refs > 0 ||
              ib->deferred_write_refs > 0 ||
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
      if (in_comp || in_blit || in_render || in_accel) {
        bad = true;
        bad_status = KMTL_ERR_INVAL;
        bad_reason = "presentDrawable forbidden inside active encoder";
        break;
      }
      if (seen_present) {
        bad = true;
        bad_status = KMTL_ERR_INVAL;
        bad_reason = "multiple presentDrawable commands in one command buffer";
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
        if (tidx < 0 || !texture_is_presentable(&w->textures[tidx])) {
          bad = true;
          bad_status = KMTL_ERR_INVAL;
          bad_reason = "swapchain drawable texture missing or not presentable";
          break;
        }
        TOUCH_TEX_IDX((size_t)tidx);
      }
      seen_present = true;
      break;
    }

    default:
      bad = true;
      break;
    }
  }

  #undef TOUCH_BUF_IDX
  #undef TOUCH_PSO_IDX
  #undef TOUCH_TEX_IDX
  #undef TOUCH_SAMP_IDX
  #undef VALIDATE_TOUCH_COMPUTE_BINDINGS
  #undef TOUCH_RPSO_IDX
  #undef TOUCH_AS_IDX
  #undef TOUCH_DS_IDX

  if (bad) {
    ctx->bad = true;
    ctx->bad_status = bad_status;
    ctx->bad_reason = bad_reason;
    return false;
  }
  return true;
}
