#ifndef KIDO_VK_COMMIT_INTERNAL_H
#define KIDO_VK_COMMIT_INTERNAL_H

/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */

#include "vk_worker_internal.h"

#define KMTL_DIRTY_PIPELINE      (1u << 0)
#define KMTL_DIRTY_VIEWPORT      (1u << 1)
#define KMTL_DIRTY_SCISSOR       (1u << 2)
#define KMTL_DIRTY_CULL          (1u << 3)
#define KMTL_DIRTY_FRONT_FACE    (1u << 4)
#define KMTL_DIRTY_DEPTH_STENCIL (1u << 5)
#define KMTL_DIRTY_STENCIL_REF   (1u << 6)
#define KMTL_DIRTY_DEPTH_BIAS    (1u << 7)
#define KMTL_DIRTY_BLEND_COLOR   (1u << 8)
#define KMTL_DIRTY_VTX_BUFS      (1u << 9)
#define KMTL_DIRTY_VTX_DESC      (1u << 10)
#define KMTL_DIRTY_FRAG_DESC     (1u << 11)
#define KMTL_DIRTY_PUSH_CONST    (1u << 12)
#define KMTL_DIRTY_ALL           0x1FFFu

typedef struct {
  vk_image_backing_t *bk;
  uint32_t mip;
  VkImageLayout layout;
  VkPipelineStageFlags2 stage;
  VkAccessFlags2 access;
  bool is_resolve;
  bool is_ds;
} vk_pass_att_info_t;

typedef struct {
  bool active;
  ptrdiff_t cur_rpso_idx;
  uint32_t rt_w;
  uint32_t rt_h;
  uint32_t eff_color_count;
  uint32_t layer_count;
  bool has_depth;
  bool has_stencil;
  bool using_legacy_rp;
  bool rp_uses_fbfetch;
  VkImageLayout color_att_layout;
  VkImageView color_att_views[KMTL_MAX_COLOR_ATTACHMENTS];
  VkImageLayout color_att_layouts[KMTL_MAX_COLOR_ATTACHMENTS];
  vk_pass_att_info_t pass_atts[KIDO_VK_ALIAS_MAX_ATTS];
  uint32_t n_pass_atts;

  kido_vk_alias_pass_state_t alias_state;
  kido_vk_att_ref_t att_refs[KIDO_VK_ALIAS_MAX_ATTS];
  uint32_t n_att_refs;
  VkRenderingAttachmentInfo reopen_color_atts[KMTL_MAX_COLOR_ATTACHMENTS];
  VkRenderingAttachmentInfo reopen_depth_att;
  VkRenderingAttachmentInfo reopen_stencil_att;
  bool has_deferred_resolve;
  VkRenderingAttachmentInfo resolve_color_atts[KMTL_MAX_COLOR_ATTACHMENTS];
  VkRenderingAttachmentInfo resolve_depth_att;
  VkRenderingAttachmentInfo resolve_stencil_att;
  VkFormat legacy_color_fmts[KMTL_MAX_COLOR_ATTACHMENTS];
  VkFormat legacy_depth_fmt;
  VkFormat legacy_stencil_fmt;
  uint32_t legacy_sample_count;
  uint32_t legacy_fb_count;
  VkImageView legacy_fb_views[KMTL_MAX_COLOR_ATTACHMENTS + 1u];
  VkImageView alias_tex_views[2][KMTL_VK_MAX_GFX_TEXTURES];

  uint32_t dirty_mask;
  VkPipeline bound_pipe;
  VkPipelineLayout bound_pipe_layout;
  VkPipelineLayout bound_ds_layout[2];
  uint32_t dirty_buf_mask[2];
  uint32_t dirty_tex_mask[2];
  uint32_t dirty_samp_mask[2];
  uint32_t bound_topo_class;
  VkPrimitiveTopology bound_topo;
  int32_t bound_prim_restart;
  uint32_t bound_vp_sc_cnt;
  uint32_t bound_vb_mask;
  VkBuffer bound_vb_buf[KMTL_MAX_BUFFER_SLOTS];
  VkDeviceSize bound_vb_off[KMTL_MAX_BUFFER_SLOTS];
  VkDeviceSize bound_vb_size[KMTL_MAX_BUFFER_SLOTS];
  VkBuffer bound_idx_buf;
  VkDeviceSize bound_idx_off;
  VkIndexType bound_idx_type;

  bool occ_active;
  uint32_t occ_cur_query;
  uint32_t occ_cur_mode;
  ptrdiff_t occ_cur_buf;
  uint64_t occ_cur_off;
  VkQueryControlFlags occ_cur_qflags;
  bool occ_has_continuations;
  uint32_t occ_next_query;
  uint32_t occ_rec_count;
  uint32_t occ_rec_qidx[KMTL_OCC_QUERY_CAP];
  ptrdiff_t occ_rec_buf[KMTL_OCC_QUERY_CAP];
  uint64_t occ_rec_off[KMTL_OCC_QUERY_CAP];
  uint32_t occ_rec_mode[KMTL_OCC_QUERY_CAP];
  bool occ_rec_is_cont[KMTL_OCC_QUERY_CAP];

  struct kmtl_viewport_data viewports[KMTL_MAX_VIEWPORTS];
  uint32_t num_viewports;
  struct kmtl_scissor_data scissors[KMTL_MAX_SCISSORS];
  uint32_t num_scissors;
  uint32_t cull_mode;
  uint32_t front_winding;
  uint32_t fill_mode;
  uint32_t depth_clip_mode;
  float depth_bias;
  float depth_bias_slope;
  float depth_bias_clamp;
  uint32_t stencil_ref_front;
  uint32_t stencil_ref_back;
  float blend_color[4];
  vk_depth_stencil_t ds;

  /* Index 0 = vertex stage, 1 = fragment stage. */
  ptrdiff_t buf_idx[2][KMTL_MAX_BUFFER_SLOTS];
  uint64_t buf_off[2][KMTL_MAX_BUFFER_SLOTS];
  bool is_bytes[2][KMTL_MAX_BUFFER_SLOTS];
  uint32_t bytes_unstaged_mask[2];
  uint32_t bytes_written_mask[2];
  uint32_t bytes_cached_mask[2];
  uint32_t bytes_ro_mask[2];
  const uint8_t *bytes_src[2][KMTL_MAX_BUFFER_SLOTS];
  uint64_t bytes_off[2][KMTL_MAX_BUFFER_SLOTS];
  uint32_t bytes_len[2][KMTL_MAX_BUFFER_SLOTS];
  ptrdiff_t tex_idx[2][KMTL_VK_MAX_GFX_TEXTURES];
  ptrdiff_t samp_idx[2][KMTL_VK_MAX_GFX_SAMPLERS];
} vk_render_enc_state_t;

/* Vulkan VK_PIPELINE_BIND_POINT_COMPUTE state tracked across Metal encoders within a CB. */
typedef struct {
  VkPipeline bound_pipe;
  VkPipelineLayout bound_pipe_layout;
  bool desc_valid;
  VkPipelineLayout bound_desc_layout;
  uint32_t pushed_buf_valid_mask;
  VkBuffer pushed_buf[KMTL_MAX_BUFFER_SLOTS];
  uint64_t pushed_buf_off[KMTL_MAX_BUFFER_SLOTS];
  uint64_t pushed_buf_range[KMTL_MAX_BUFFER_SLOTS];
  VkDescriptorType pushed_buf_type[KMTL_MAX_BUFFER_SLOTS];
  uint32_t pushed_tex_valid_mask;
  VkImageView pushed_tex_view[KMTL_VK_MAX_GFX_TEXTURES];
  VkImageLayout pushed_tex_layout[KMTL_VK_MAX_GFX_TEXTURES];
  VkDescriptorType pushed_tex_type[KMTL_VK_MAX_GFX_TEXTURES];
  uint32_t pushed_samp_valid_mask;
  VkSampler pushed_samp[KMTL_VK_MAX_GFX_SAMPLERS];
  bool pc_valid;
  VkPipelineLayout bound_pc_layout;
  uint32_t bound_pc_size;
  uint8_t bound_pc_data[KIDO_AIR2_MAX_IMMEDIATE_BYTES];
} vk_comp_hw_state_t;

/* Per-Metal compute encoder logical tracking state. */
typedef struct {
  uint32_t dirty_buf_mask;
  uint32_t dirty_tex_mask;
  uint32_t dirty_samp_mask;
  uint32_t dirty_accel_mask;
  bool last_buf_mode_valid;
  bool last_is_binary;
  bool last_has_imm;
  bool ptr_pc_dirty;
  uint32_t ptr_pc[32];
  uint32_t tg_mem_bytes[KMTL_MAX_TG_MEM_SLOTS];
} vk_comp_enc_state_t;

static inline void comp_hw_invalidate_pc(vk_comp_hw_state_t *hw) {
  if (!hw) return;
  hw->pc_valid = false;
  hw->bound_pc_layout = VK_NULL_HANDLE;
  hw->bound_pc_size = 0u;
}

static inline void comp_hw_invalidate(vk_comp_hw_state_t *hw) {
  if (!hw) return;
  hw->bound_pipe = VK_NULL_HANDLE;
  hw->bound_pipe_layout = VK_NULL_HANDLE;
  hw->desc_valid = false;
  hw->bound_desc_layout = VK_NULL_HANDLE;
  hw->pushed_buf_valid_mask = 0u;
  hw->pushed_tex_valid_mask = 0u;
  hw->pushed_samp_valid_mask = 0u;
  comp_hw_invalidate_pc(hw);
}

static inline void comp_enc_mark_all_dirty(vk_comp_enc_state_t *c) {
  if (!c) return;
  c->dirty_buf_mask = ~0u;
  c->dirty_tex_mask = ~0u;
  c->dirty_samp_mask = ~0u;
  c->dirty_accel_mask = ~0u;
  c->last_buf_mode_valid = false;
  c->ptr_pc_dirty = true;
}

#define KMTL_SB_CACHE_CAP 64u
#define KMTL_SB_CACHE_MASK (KMTL_SB_CACHE_CAP - 1u)
#define KMTL_SB_CACHE_MAX_BYTES 1024u

typedef struct {
  uint64_t hash;
  uint64_t stage_off;
  uint32_t len;
  uint32_t gen;
} vk_sb_cache_ent_t;

typedef struct {
  vk_sb_cache_ent_t ent[KMTL_SB_CACHE_CAP];
  uint32_t gen;
} vk_sb_cache_t;

static inline void sb_cache_reset(vk_sb_cache_t *c) {
  if (!c) return;
  c->gen++;
  if (c->gen == 0u) {
    memset(c->ent, 0, sizeof(c->ent));
    c->gen = 1u;
  }
}

static inline uint64_t sb_cache_hash(const uint8_t *src, uint32_t len) {
  return kido_vk_bytes_hash(src, len);
}

static inline bool sb_cache_lookup(const vk_sb_cache_t *c,
                                   const uint8_t *staging_ptr,
                                   uint64_t staging_cursor,
                                   const uint8_t *src,
                                   uint32_t len,
                                   uint64_t align,
                                   uint64_t *out_hash,
                                   uint64_t *out_off) {
  if (!c || !staging_ptr || !src || len == 0u || len > KMTL_SB_CACHE_MAX_BYTES) return false;
  uint64_t h = sb_cache_hash(src, len);
  if (out_hash) *out_hash = h;
  if (c->gen == 0u) return false;
  uint32_t base = (uint32_t)h & KMTL_SB_CACHE_MASK;
  for (uint32_t p = 0u; p < 4u; p++) {
    const vk_sb_cache_ent_t *e = &c->ent[(base + p) & KMTL_SB_CACHE_MASK];
    if (e->gen != c->gen) continue;
    if (e->len == len && e->hash == h &&
        (align <= 1ULL || (e->stage_off % align) == 0ULL) &&
        e->stage_off <= staging_cursor && len <= staging_cursor - e->stage_off &&
        memcmp(staging_ptr + e->stage_off, src, len) == 0) {
      *out_off = e->stage_off;
      return true;
    }
  }
  return false;
}

static inline void sb_cache_insert(vk_sb_cache_t *c,
                                   uint64_t hash,
                                   uint32_t len,
                                   uint64_t stage_off) {
  if (!c || len == 0u || len > KMTL_SB_CACHE_MAX_BYTES) return;
  if (c->gen == 0u) c->gen = 1u;
  uint32_t base = (uint32_t)hash & KMTL_SB_CACHE_MASK;
  uint32_t slot_idx = base;
  for (uint32_t p = 0u; p < 4u; p++) {
    uint32_t idx = (base + p) & KMTL_SB_CACHE_MASK;
    if (c->ent[idx].gen != c->gen) {
      slot_idx = idx;
      break;
    }
  }
  c->ent[slot_idx] = (vk_sb_cache_ent_t){
      .hash = hash,
      .stage_off = stage_off,
      .len = len,
      .gen = c->gen,
  };
}

typedef struct {
  worker_t *w;
  const struct kmtl_req_hdr *req;
  const uint8_t *stream;
  uint32_t stream_len;
  vk_cmd_slot_t *slot;
  VkCommandBuffer cmd_buf;
  uint64_t queue_handle;
  uint64_t queue_seq;
  uint64_t touch_gen;
  uint64_t g_bytes_align;

  bool bad;
  int32_t bad_status;
  const char *bad_reason;
  bool gpu_fatal;

  uint64_t staging_cursor;
  uint32_t chunk_dispatches;
  uint64_t chunk_workgroups;
  bool any_gpu_cmd;
  bool did_intermediate_flush;
  bool submitted_pending;
  uint64_t first_submit_ns;
  bool use_ts;
  uint64_t cur_enc_id;

  ptrdiff_t cur_pso_idx;
  bool in_comp_concurrent;
  ptrdiff_t bound_buf_idx[KMTL_MAX_BUFFER_SLOTS];
  ptrdiff_t comp_accel_idx[KMTL_MAX_BUFFER_SLOTS];
  uint64_t bound_off[KMTL_MAX_BUFFER_SLOTS];
  bool bound_is_bytes[KMTL_MAX_BUFFER_SLOTS];
  uint32_t bound_is_bytes_mask;
  uint32_t bound_bytes_unstaged_mask;
  uint32_t bound_bytes_written_mask;
  uint32_t bound_bytes_cached_mask;
  uint32_t bound_bytes_ro_mask;
  VkBuffer ro_const_buf;
  const uint8_t *bound_bytes_src[KMTL_MAX_BUFFER_SLOTS];
  uint64_t bound_bytes_off[KMTL_MAX_BUFFER_SLOTS];
  uint32_t bound_bytes_len[KMTL_MAX_BUFFER_SLOTS];
  ptrdiff_t comp_tex_idx[KMTL_VK_MAX_GFX_TEXTURES];
  ptrdiff_t comp_samp_idx[KMTL_VK_MAX_GFX_SAMPLERS];
  vk_comp_hw_state_t comp_hw;
  vk_comp_enc_state_t comp;
  vk_sb_cache_t sb_cache;

  vk_render_enc_state_t rs;
} vk_commit_ctx_t;

static inline bool is_graphics_cmd_op(uint16_t op) {
  return (op == KMTL_CMD_SET_COMPUTE_TEXTURE || op == KMTL_CMD_SET_COMPUTE_SAMPLER ||
          (op >= KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE && op <= KMTL_CMD_BLIT_GENERATE_MIPMAPS) ||
          (op >= KMTL_CMD_BEGIN_RENDER_PASS && op <= KMTL_CMD_SET_BLEND_COLOR) ||
          (op >= KMTL_CMD_SET_VERTEX_BUFFER && op <= KMTL_CMD_SET_FRAGMENT_SAMPLER) ||
          (op >= KMTL_CMD_DRAW_PRIMITIVES && op <= KMTL_CMD_DRAW_INDEXED_PRIMITIVES_INDIRECT));
}

static inline uint64_t gfx_bytes_align(const worker_t *w) {
  uint64_t a = w->staging_align;
  if (w->props.limits.minUniformBufferOffsetAlignment > a) {
    a = w->props.limits.minUniformBufferOffsetAlignment;
  }
  return a ? a : 16u;
}

static inline const uint8_t *buf_cpu_read_ptr(const worker_t *w, const vk_buffer_t *b) {
  if (!b || !b->active || b->is_private) return NULL;
  if (b->mapped) return (const uint8_t *)b->mapped;
  if (w && w->shm_base && b->shm_offset != KMTL_SHM_OFFSET_NONE &&
      (b->is_dmabuf || b->is_host_ptr) && b->shm_len >= b->aligned_len) {
    return w->shm_base + b->shm_offset;
  }
  return NULL;
}

/* vk_render_hoist.c */
bool vk_rp_hoist_readonly_unaligned(vk_commit_ctx_t *ctx, size_t next_pos);

/* vk_draw_state.c */
void render_enc_set_default_ds(vk_depth_stencil_t *ds);
void render_enc_reset(vk_render_enc_state_t *rs,
                      uint32_t rt_w,
                      uint32_t rt_h,
                      uint32_t eff_color_count,
                      bool has_depth,
                      bool has_stencil);
bool stage_has_bindings(const kido_spv_info_t *spv, uint32_t target_set, uint32_t extra_buf_mask);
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
                                  uint32_t bytes_ro_mask);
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
                               const VkImageLayout *input_att_layouts);
bool prepare_draw_call(worker_t *w,
                       vk_cmd_slot_t *slot,
                       vk_render_enc_state_t *rs,
                       vk_sb_cache_t *sb_cache,
                       uint32_t client_id,
                       VkBuffer *io_ro_const_buf,
                       uint64_t *io_staging_cursor,
                       uint32_t primitive_type,
                       const char **out_err);

/* vk_cmd_validate.c */
bool vk_commit_validate_stream(vk_commit_ctx_t *ctx);

/* vk_cmd_compute.c */
void vk_cmd_record_end_compute(vk_commit_ctx_t *ctx);
bool vk_cmd_record_compute(vk_commit_ctx_t *ctx,
                           const struct kmtl_cmd_hdr *hdr,
                           const uint8_t *rec);

/* vk_cmd_blit.c */
bool vk_cmd_record_blit(vk_commit_ctx_t *ctx,
                        const struct kmtl_cmd_hdr *hdr,
                        const uint8_t *rec);

/* vk_cmd_render.c */
void vk_cmd_record_end_render(vk_commit_ctx_t *ctx);
bool vk_cmd_record_render(vk_commit_ctx_t *ctx,
                          const struct kmtl_cmd_hdr *hdr,
                          const uint8_t *rec,
                          size_t next_pos);

/* vk_commit.c */
bool vk_commit_flush_chunk(vk_commit_ctx_t *ctx);
bool vk_commit_flush_chunk_async(vk_commit_ctx_t *ctx);

#endif /* KIDO_VK_COMMIT_INTERNAL_H */
