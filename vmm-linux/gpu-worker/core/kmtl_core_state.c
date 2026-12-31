/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kmtl_core_state.h"
#include "kmtl_core_wire.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

void kmtl_handle_alloc_init(kmtl_handle_alloc_t *a) {
  if (!a) return;
  a->next_handle = 1ULL;
  a->next_buf_handle = 1ULL;
  a->wrapped = false;
}

bool kmtl_handle_alloc_next(kmtl_handle_alloc_t *a,
                            bool require_buf_tag_safe,
                            kmtl_handle_in_use_fn in_use_fn,
                            void *ctx,
                            uint64_t *out_handle) {
  if (!a || !out_handle) return false;
  const uint64_t buf_limit = (uint64_t)(KMTL_CORE_PTR_TAG_BYTES - 1u);
  const uint64_t gen_limit = UINT64_MAX - 2ULL;
  if (a->next_handle == 0ULL) a->next_handle = 1ULL;
  if (a->next_buf_handle == 0ULL) a->next_buf_handle = 1ULL;

  if (!require_buf_tag_safe) {
    if (!a->wrapped && a->next_handle <= gen_limit) {
      uint64_t cand = a->next_handle;
      a->next_handle = (cand >= gen_limit) ? 1ULL : (cand + 1ULL);
      if (a->next_handle == 1ULL) a->wrapped = true;
      *out_handle = cand;
      return true;
    }
    for (uint32_t probe = 0u; probe < 4096u; probe++) {
      uint64_t cand = a->next_handle;
      if (cand == 0ULL || cand > gen_limit) {
        cand = 1ULL;
        a->wrapped = true;
      }
      a->next_handle = (cand >= gen_limit) ? 1ULL : (cand + 1ULL);
      if (a->next_handle == 1ULL) a->wrapped = true;
      if (!in_use_fn || !in_use_fn(ctx, cand)) {
        *out_handle = cand;
        return true;
      }
    }
    return false;
  }

  if (!a->wrapped && a->next_handle <= buf_limit) {
    uint64_t cand = a->next_handle;
    a->next_handle = cand + 1ULL;
    a->next_buf_handle = (cand < buf_limit) ? (cand + 1ULL) : 1ULL;
    *out_handle = cand;
    return true;
  }
  for (uint32_t probe = 0u; probe < 4096u; probe++) {
    uint64_t cand = a->next_buf_handle;
    if (cand == 0ULL || cand > buf_limit) cand = 1ULL;
    a->next_buf_handle = (cand >= buf_limit) ? 1ULL : (cand + 1ULL);
    if (!in_use_fn || !in_use_fn(ctx, cand)) {
      if (a->next_handle <= cand && cand < gen_limit) a->next_handle = cand + 1ULL;
      *out_handle = cand;
      return true;
    }
  }
  return false;
}

void kmtl_worker_quotas_init_defaults(kmtl_worker_quotas_t *q) {
  if (!q) return;
  q->max_inflight_cmds = 64u;
  q->max_clients = 512u;
  q->max_buffers_per_client = 4096u;
  q->max_libs_per_client = 256u;
  q->max_fns_per_client = 1024u;
  q->max_psos_per_client = 1024u;
  q->max_queues_per_client = 128u;
  q->max_textures_per_client = 2048u;
  q->max_samplers_per_client = 512u;
  q->max_ds_per_client = 256u;
  q->max_rpsos_per_client = 512u;
  q->max_rpc_bytes = KMTL_MAX_IN_PAYLOAD;
  q->max_shm_bytes = 2ULL << 30;
  q->max_vram_bytes = 2ULL << 30;
  q->max_lib_source_bytes = KMTL_CORE_MAX_LIB_SOURCE_BYTES;
  q->max_total_lib_source_bytes = KMTL_CORE_MAX_TOTAL_LIB_SOURCE_BYTES;
  q->max_total_lib_binary_bytes = KMTL_CORE_MAX_TOTAL_LIB_BINARY_BYTES;
  q->max_total_fn_bytes = KMTL_CORE_MAX_TOTAL_FN_BYTES;
  q->drain_timeout_ms = 30000ULL;
  q->fence_timeout_ms = 10000ULL;
  q->compile_timeout_ms = 15000ULL;
}

void kmtl_comp_slot_write(void *comp_slot_ptr,
                          uint64_t completed_seq,
                          uint64_t scheduled_seq,
                          int32_t last_error,
                          uint32_t generation,
                          uint64_t start_ns,
                          uint64_t end_ns,
                          uint64_t error_seq) {
  if (!comp_slot_ptr) return;
  struct kmtl_queue_completion *slot = (struct kmtl_queue_completion *)comp_slot_ptr;
  slot->scheduled_seq = scheduled_seq;
  slot->last_error = last_error;
  slot->generation = generation;
  slot->gpu_start_ns = start_ns;
  slot->gpu_end_ns = end_ns;
  slot->error_seq = error_seq;
  atomic_thread_fence(memory_order_release);
  _Atomic uint64_t *done_ptr = (_Atomic uint64_t *)&slot->completed_seq;
  atomic_store_explicit(done_ptr, completed_seq, memory_order_release);
}

void kmtl_hazard_set_init(kmtl_gpu_hazard_set_t *hs) {
  if (!hs) return;
  hs->entries = NULL;
  hs->count = 0u;
  hs->cap = 0u;
}

void kmtl_hazard_set_free(kmtl_gpu_hazard_set_t *hs) {
  if (!hs) return;
  free(hs->entries);
  hs->entries = NULL;
  hs->count = 0u;
  hs->cap = 0u;
}

void kmtl_residency_set_init(kmtl_gpu_residency_set_t *rs) {
  if (!rs) return;
  rs->entries = NULL;
  rs->count = 0u;
  rs->cap = 0u;
}

void kmtl_residency_set_free(kmtl_gpu_residency_set_t *rs) {
  if (!rs) return;
  free(rs->entries);
  rs->entries = NULL;
  rs->count = 0u;
  rs->cap = 0u;
}

bool kmtl_residency_set_add(kmtl_gpu_residency_set_t *rs,
                            uint64_t handle,
                            uint32_t kind,
                            uint32_t usage,
                            uint32_t stages,
                            uint32_t enc_idx) {
  if (!rs || handle == 0ULL) return false;
  for (size_t i = 0u; i < rs->count; i++) {
    kmtl_gpu_residency_entry_t *e = &rs->entries[i];
    if (e->enc_idx == enc_idx && e->handle == handle && e->kind == kind) {
      e->usage |= usage;
      e->stages |= stages;
      return true;
    }
  }
  if (rs->count == rs->cap) {
    size_t ncap = 0u;
    kmtl_gpu_residency_entry_t *ne = (kmtl_gpu_residency_entry_t *)kmtl_safe_grow_array(
        rs->entries, rs->cap, 16u, sizeof(*ne), &ncap, false);
    if (!ne) return false;
    rs->entries = ne;
    rs->cap = ncap;
  }
  rs->entries[rs->count++] = (kmtl_gpu_residency_entry_t){
      .handle = handle, .kind = kind, .usage = usage, .stages = stages, .enc_idx = enc_idx,
  };
  return true;
}

static void hazard_merge_entry(kmtl_gpu_hazard_entry_t *e,
                               uint64_t offset,
                               uint64_t length,
                               uint32_t stage_mask,
                               bool is_write) {
  e->stage_mask |= stage_mask;
  if (is_write) e->is_write = 1u;
  if (e->is_texture) return;
  if (length == 0ULL) return;
  if (e->length == 0ULL) {
    e->offset = offset;
    e->length = length;
    return;
  }
  uint64_t e_end = (e->length > UINT64_MAX - e->offset) ? UINT64_MAX : (e->offset + e->length);
  uint64_t n_end = (length > UINT64_MAX - offset) ? UINT64_MAX : (offset + length);
  uint64_t start = (offset < e->offset) ? offset : e->offset;
  uint64_t end = (n_end > e_end) ? n_end : e_end;
  e->offset = start;
  e->length = end - start;
}

bool kmtl_hazard_set_add(kmtl_gpu_hazard_set_t *hs,
                         uint64_t resource_handle,
                         bool is_texture,
                         uint64_t offset,
                         uint64_t length,
                         uint32_t stage_mask,
                         bool is_write) {
  if (!hs || resource_handle == 0ULL) return false;
  uint8_t tex_flag = is_texture ? 1u : 0u;
  for (size_t i = 0u; i < hs->count; i++) {
    if (hs->entries[i].resource_handle == resource_handle &&
        hs->entries[i].is_texture == tex_flag) {
      hazard_merge_entry(&hs->entries[i], offset, length, stage_mask, is_write);
      return true;
    }
  }
  if (hs->count >= KMTL_CORE_MAX_CB_HAZARDS) return false;
  if (hs->count == hs->cap) {
    size_t ncap = 0u;
    kmtl_gpu_hazard_entry_t *ne = (kmtl_gpu_hazard_entry_t *)kmtl_safe_grow_array(
        hs->entries, hs->cap, 16u, sizeof(*ne), &ncap, false);
    if (!ne) return false;
    hs->entries = ne;
    hs->cap = ncap;
  }
  kmtl_gpu_hazard_entry_t *e = &hs->entries[hs->count++];
  e->resource_handle = resource_handle;
  e->offset = offset;
  e->length = length;
  e->stage_mask = stage_mask;
  e->is_texture = tex_flag;
  e->is_write = is_write ? 1u : 0u;
  e->reserved[0] = 0u;
  e->reserved[1] = 0u;
  return true;
}

/* Open-addressed O(1) deduplication map for single-pass command stream hazard extraction. */
#define HAZARD_MAP_INLINE_BUCKETS 256u
#define HAZARD_MAP_EMPTY          0xFFFFFFFFu

typedef struct {
  uint32_t *buckets;
  uint32_t inline_buckets[HAZARD_MAP_INLINE_BUCKETS];
  size_t mask;
  bool heap_owned;
} hazard_dedup_map_t;

static void hazard_map_init(hazard_dedup_map_t *m) {
  m->buckets = m->inline_buckets;
  m->mask = HAZARD_MAP_INLINE_BUCKETS - 1u;
  m->heap_owned = false;
  memset(m->inline_buckets, 0xFF, sizeof(m->inline_buckets));
}

static void hazard_map_free(hazard_dedup_map_t *m) {
  if (m->heap_owned) free(m->buckets);
  m->buckets = NULL;
  m->heap_owned = false;
}

static inline size_t hazard_key_hash(uint64_t handle, uint8_t is_tex) {
  uint64_t x = handle ^ ((uint64_t)is_tex * 0x9E3779B97F4A7C15ULL);
  x ^= x >> 33;
  x *= 0xff51afd7ed558ccdULL;
  x ^= x >> 33;
  return (size_t)x;
}

static bool hazard_map_grow(hazard_dedup_map_t *m, const kmtl_gpu_hazard_set_t *hs) {
  size_t old_cap = m->mask + 1u;
  size_t new_cap = old_cap * 2u;
  if (new_cap > 16384u) return false;
  uint32_t *nb = (uint32_t *)malloc(new_cap * sizeof(uint32_t));
  if (!nb) return false;
  memset(nb, 0xFF, new_cap * sizeof(uint32_t));
  size_t nmask = new_cap - 1u;
  for (size_t i = 0u; i < hs->count; i++) {
    size_t pos = hazard_key_hash(hs->entries[i].resource_handle, hs->entries[i].is_texture) & nmask;
    while (nb[pos] != HAZARD_MAP_EMPTY) pos = (pos + 1u) & nmask;
    nb[pos] = (uint32_t)i;
  }
  if (m->heap_owned) free(m->buckets);
  m->buckets = nb;
  m->mask = nmask;
  m->heap_owned = true;
  return true;
}

static int32_t hazard_map_add(kmtl_gpu_hazard_set_t *hs,
                              hazard_dedup_map_t *m,
                              uint64_t resource_handle,
                              bool is_texture,
                              uint64_t offset,
                              uint64_t length,
                              uint32_t stage_mask,
                              bool is_write) {
  if (!hs) return KMTL_OK;
  if (resource_handle == 0ULL) return KMTL_ERR_INVAL;
  uint8_t tex_flag = is_texture ? 1u : 0u;
  size_t pos = hazard_key_hash(resource_handle, tex_flag) & m->mask;
  for (;;) {
    uint32_t idx = m->buckets[pos];
    if (idx == HAZARD_MAP_EMPTY) break;
    if (hs->entries[idx].resource_handle == resource_handle &&
        hs->entries[idx].is_texture == tex_flag) {
      hazard_merge_entry(&hs->entries[idx], offset, length, stage_mask, is_write);
      return KMTL_OK;
    }
    pos = (pos + 1u) & m->mask;
  }
  if (hs->count >= KMTL_CORE_MAX_CB_HAZARDS) return KMTL_ERR_NOSPC;
  if ((hs->count + 1u) * 2u > (m->mask + 1u)) {
    if (!hazard_map_grow(m, hs)) return KMTL_ERR_NOMEM;
    pos = hazard_key_hash(resource_handle, tex_flag) & m->mask;
    while (m->buckets[pos] != HAZARD_MAP_EMPTY) pos = (pos + 1u) & m->mask;
  }
  if (hs->count == hs->cap) {
    size_t ncap = 0u;
    kmtl_gpu_hazard_entry_t *ne = (kmtl_gpu_hazard_entry_t *)kmtl_safe_grow_array(
        hs->entries, hs->cap, 16u, sizeof(*ne), &ncap, false);
    if (!ne) return KMTL_ERR_NOMEM;
    hs->entries = ne;
    hs->cap = ncap;
  }
  uint32_t new_idx = (uint32_t)hs->count++;
  kmtl_gpu_hazard_entry_t *e = &hs->entries[new_idx];
  e->resource_handle = resource_handle;
  e->offset = offset;
  e->length = length;
  e->stage_mask = stage_mask;
  e->is_texture = tex_flag;
  e->is_write = is_write ? 1u : 0u;
  e->reserved[0] = 0u;
  e->reserved[1] = 0u;
  m->buckets[pos] = new_idx;
  return KMTL_OK;
}

enum {
  ENC_NONE = 0,
  ENC_COMPUTE = 1,
  ENC_BLIT = 2,
  ENC_RENDER = 3,
  ENC_ACCEL = 4,
};

static bool check_buf_range(uint64_t buf_len, uint64_t off, uint64_t sz) {
  if (off > buf_len) return false;
  if (sz > buf_len - off) return false;
  return true;
}

static int32_t add_bound_compute_hazards(kmtl_gpu_hazard_set_t *out_hazards,
                                         hazard_dedup_map_t *hmap,
                                         uint32_t *dirty_mask,
                                         const uint64_t bound_bufs[KMTL_MAX_BUFFER_SLOTS],
                                         const uint64_t bound_offs[KMTL_MAX_BUFFER_SLOTS],
                                         const uint64_t bound_lens[KMTL_MAX_BUFFER_SLOTS]) {
  if (!out_hazards || !dirty_mask) return KMTL_OK;
  uint32_t mask = *dirty_mask;
  while (mask != 0u) {
    uint32_t s = (uint32_t)__builtin_ctz(mask);
    mask &= (mask - 1u);
    if (s < KMTL_MAX_BUFFER_SLOTS && bound_bufs[s] != 0ULL) {
      int32_t rc = hazard_map_add(out_hazards, hmap, bound_bufs[s], false, bound_offs[s],
                                  bound_lens[s], KMTL_STAGE_COMPUTE, true);
      if (rc != KMTL_OK) return rc;
    }
  }
  *dirty_mask = 0u;
  return KMTL_OK;
}

static int32_t kmtl_cmd_validate_inner(const uint8_t *cmd_bytes,
                                       size_t cmd_len,
                                       const kmtl_cmd_lookup_t *lookup,
                                       kmtl_gpu_hazard_set_t *out_hazards,
                                       kmtl_gpu_residency_set_t *out_residencies,
                                       hazard_dedup_map_t *hmap) {
  int enc = ENC_NONE;
  uint32_t enc_idx = 0u;
  uint32_t present_count = 0u;
  uint32_t total_use_decls = 0u;
  uint32_t enc_use_views = 0u;
  uint64_t enc_use_keys[KMTL_MAX_USE_RESOURCES_PER_ENC];
  bool has_compute_pso = false;
  bool has_render_pso = false;
  uint32_t comp_slot_dirty = 0u;
  uint64_t bound_comp_bufs[KMTL_MAX_BUFFER_SLOTS];
  uint64_t bound_comp_offs[KMTL_MAX_BUFFER_SLOTS];
  uint64_t bound_comp_lens[KMTL_MAX_BUFFER_SLOTS];
  uint64_t bound_vtx_bufs[KMTL_MAX_BUFFER_SLOTS];
  uint64_t bound_frag_bufs[KMTL_MAX_BUFFER_SLOTS];
  memset(bound_comp_bufs, 0, sizeof(bound_comp_bufs));
  memset(bound_comp_offs, 0, sizeof(bound_comp_offs));
  memset(bound_comp_lens, 0, sizeof(bound_comp_lens));
  memset(bound_vtx_bufs, 0, sizeof(bound_vtx_bufs));
  memset(bound_frag_bufs, 0, sizeof(bound_frag_bufs));

  size_t pos = 0u;
  while (pos < cmd_len) {
    if (cmd_len - pos < sizeof(struct kmtl_cmd_hdr)) return KMTL_ERR_INVAL;
    struct kmtl_cmd_hdr hdr;
    memcpy(&hdr, cmd_bytes + pos, sizeof(hdr));
    if (hdr.size < sizeof(struct kmtl_cmd_hdr) || (hdr.size & 3u) != 0u ||
        hdr.size > cmd_len - pos) {
      return KMTL_ERR_INVAL;
    }
    const uint8_t *rec = cmd_bytes + pos;

    switch (hdr.op) {
    case KMTL_CMD_BEGIN_COMPUTE:
      if (enc != ENC_NONE) return KMTL_ERR_INVAL;
      enc = ENC_COMPUTE;
      enc_idx++;
      enc_use_views = 0u;
      has_compute_pso = false;
      comp_slot_dirty = 0u;
      memset(bound_comp_bufs, 0, sizeof(bound_comp_bufs));
      memset(bound_comp_offs, 0, sizeof(bound_comp_offs));
      memset(bound_comp_lens, 0, sizeof(bound_comp_lens));
      break;

    case KMTL_CMD_BEGIN_BLIT:
      if (enc != ENC_NONE) return KMTL_ERR_INVAL;
      enc = ENC_BLIT;
      enc_idx++;
      enc_use_views = 0u;
      break;

    case KMTL_CMD_BEGIN_ACCEL_STRUCT:
      if (enc != ENC_NONE) return KMTL_ERR_INVAL;
      enc = ENC_ACCEL;
      enc_idx++;
      enc_use_views = 0u;
      break;

    case KMTL_CMD_BEGIN_RENDER_PASS: {
      if (enc != ENC_NONE) return KMTL_ERR_INVAL;
      if (hdr.size < sizeof(struct kmtl_cmd_begin_render_pass)) return KMTL_ERR_INVAL;
      struct kmtl_cmd_begin_render_pass rp;
      memcpy(&rp, rec, sizeof(rp));
      if (rp.color_count > KMTL_MAX_COLOR_ATTACHMENTS) return KMTL_ERR_INVAL;
      size_t need = sizeof(rp) + (size_t)rp.color_count * sizeof(struct kmtl_rp_color_attach);
      if (hdr.size < need) return KMTL_ERR_INVAL;
      struct kmtl_rp_color_attach colors[KMTL_MAX_COLOR_ATTACHMENTS];
      for (uint32_t i = 0u; i < rp.color_count; i++) {
        memcpy(&colors[i], rec + sizeof(rp) + (size_t)i * sizeof(colors[0]), sizeof(colors[0]));
      }
      int32_t rprc = kmtl_validate_render_pass_cmd(&rp, colors, lookup);
      if (rprc != KMTL_OK) return rprc;
      for (uint32_t i = 0u; i < rp.color_count; i++) {
        const struct kmtl_rp_color_attach ca = colors[i];
        if (ca.tex_handle != 0ULL) {
          if (!lookup->tex_lookup(lookup->ctx, lookup->client_id, ca.tex_handle)) {
            return KMTL_ERR_INVALID_HANDLE;
          }
          int32_t hrc = hazard_map_add(out_hazards, hmap, ca.tex_handle, true, 0ULL, 0ULL,
                                       KMTL_STAGE_FRAGMENT, true);
          if (hrc != KMTL_OK) return hrc;
        }
        if (ca.resolve_tex_handle != 0ULL) {
          if (!lookup->tex_lookup(lookup->ctx, lookup->client_id, ca.resolve_tex_handle)) {
            return KMTL_ERR_INVALID_HANDLE;
          }
          int32_t hrc = hazard_map_add(out_hazards, hmap, ca.resolve_tex_handle, true, 0ULL, 0ULL,
                                       KMTL_STAGE_FRAGMENT, true);
          if (hrc != KMTL_OK) return hrc;
        }
      }
      if (rp.depth.tex_handle != 0ULL) {
        if (!lookup->tex_lookup(lookup->ctx, lookup->client_id, rp.depth.tex_handle)) {
          return KMTL_ERR_INVALID_HANDLE;
        }
        int32_t hrc = hazard_map_add(out_hazards, hmap, rp.depth.tex_handle, true, 0ULL, 0ULL,
                                     KMTL_STAGE_FRAGMENT, true);
        if (hrc != KMTL_OK) return hrc;
      }
      if (rp.depth.resolve_tex_handle != 0ULL) {
        if (!lookup->tex_lookup(lookup->ctx, lookup->client_id, rp.depth.resolve_tex_handle)) {
          return KMTL_ERR_INVALID_HANDLE;
        }
        int32_t hrc = hazard_map_add(out_hazards, hmap, rp.depth.resolve_tex_handle, true, 0ULL,
                                     0ULL, KMTL_STAGE_FRAGMENT, true);
        if (hrc != KMTL_OK) return hrc;
      }
      if (rp.stencil.tex_handle != 0ULL) {
        if (!lookup->tex_lookup(lookup->ctx, lookup->client_id, rp.stencil.tex_handle)) {
          return KMTL_ERR_INVALID_HANDLE;
        }
        int32_t hrc = hazard_map_add(out_hazards, hmap, rp.stencil.tex_handle, true, 0ULL, 0ULL,
                                     KMTL_STAGE_FRAGMENT, true);
        if (hrc != KMTL_OK) return hrc;
      }
      if (rp.stencil.resolve_tex_handle != 0ULL) {
        if (!lookup->tex_lookup(lookup->ctx, lookup->client_id, rp.stencil.resolve_tex_handle)) {
          return KMTL_ERR_INVALID_HANDLE;
        }
        int32_t hrc = hazard_map_add(out_hazards, hmap, rp.stencil.resolve_tex_handle, true, 0ULL,
                                     0ULL, KMTL_STAGE_FRAGMENT, true);
        if (hrc != KMTL_OK) return hrc;
      }
      enc = ENC_RENDER;
      enc_idx++;
      enc_use_views = 0u;
      has_render_pso = false;
      memset(bound_vtx_bufs, 0, sizeof(bound_vtx_bufs));
      memset(bound_frag_bufs, 0, sizeof(bound_frag_bufs));
      break;
    }

    case KMTL_CMD_END_ENCODER:
      if (enc == ENC_NONE) return KMTL_ERR_INVAL;
      enc = ENC_NONE;
      has_compute_pso = false;
      has_render_pso = false;
      comp_slot_dirty = 0u;
      break;

    case KMTL_CMD_SET_PIPELINE: {
      if (enc != ENC_COMPUTE || hdr.size < sizeof(struct kmtl_cmd_set_pipeline)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_set_pipeline c;
      memcpy(&c, rec, sizeof(c));
      if (!lookup->pso_lookup(lookup->ctx, lookup->client_id, c.pso_handle, false)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      has_compute_pso = true;
      break;
    }

    case KMTL_CMD_SET_BUFFER: {
      if (enc != ENC_COMPUTE || hdr.size < sizeof(struct kmtl_cmd_set_buffer)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_set_buffer c;
      memcpy(&c, rec, sizeof(c));
      if (c.index >= KMTL_MAX_BUFFER_SLOTS) return KMTL_ERR_INVAL;
      if (c.buf_handle == 0ULL) {
        bound_comp_bufs[c.index] = 0ULL;
        bound_comp_offs[c.index] = 0ULL;
        bound_comp_lens[c.index] = 0ULL;
        comp_slot_dirty &= ~(1u << c.index);
      } else {
        uint64_t blen = 0ULL;
        if (!lookup->buf_lookup(lookup->ctx, lookup->client_id, c.buf_handle, &blen)) {
          return KMTL_ERR_INVALID_HANDLE;
        }
        if (c.offset > blen) return KMTL_ERR_INVAL;
        bound_comp_bufs[c.index] = c.buf_handle;
        bound_comp_offs[c.index] = c.offset;
        bound_comp_lens[c.index] = blen - c.offset;
        comp_slot_dirty |= (1u << c.index);
      }
      break;
    }

    case KMTL_CMD_SET_BUFFER_OFFSET: {
      if (enc != ENC_COMPUTE || hdr.size < sizeof(struct kmtl_cmd_set_buffer_offset)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_set_buffer_offset c;
      memcpy(&c, rec, sizeof(c));
      if (c.index >= KMTL_MAX_BUFFER_SLOTS || bound_comp_bufs[c.index] == 0ULL) {
        return KMTL_ERR_INVAL;
      }
      uint64_t blen = 0ULL;
      if (!lookup->buf_lookup(lookup->ctx, lookup->client_id, bound_comp_bufs[c.index], &blen)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      if (c.offset > blen) return KMTL_ERR_INVAL;
      bound_comp_offs[c.index] = c.offset;
      bound_comp_lens[c.index] = blen - c.offset;
      comp_slot_dirty |= (1u << c.index);
      break;
    }

    case KMTL_CMD_SET_BYTES:
    case KMTL_CMD_SET_VERTEX_BYTES:
    case KMTL_CMD_SET_FRAGMENT_BYTES: {
      if (hdr.size < sizeof(struct kmtl_cmd_set_bytes)) return KMTL_ERR_INVAL;
      struct kmtl_cmd_set_bytes c;
      memcpy(&c, rec, sizeof(c));
      if (c.index >= KMTL_MAX_BUFFER_SLOTS || c.length > KMTL_MAX_SET_BYTES) return KMTL_ERR_INVAL;
      if ((uint64_t)sizeof(c) + (uint64_t)c.length > (uint64_t)hdr.size) return KMTL_ERR_INVAL;
      if (hdr.op == KMTL_CMD_SET_BYTES) {
        if (enc != ENC_COMPUTE) return KMTL_ERR_INVAL;
        bound_comp_bufs[c.index] = 0ULL;
        comp_slot_dirty &= ~(1u << c.index);
      } else if (enc != ENC_RENDER) {
        return KMTL_ERR_INVAL;
      } else if (hdr.op == KMTL_CMD_SET_VERTEX_BYTES) {
        bound_vtx_bufs[c.index] = 0ULL;
      } else {
        bound_frag_bufs[c.index] = 0ULL;
      }
      break;
    }

    case KMTL_CMD_SET_TG_MEM: {
      if (enc != ENC_COMPUTE || hdr.size < sizeof(struct kmtl_cmd_set_tg_mem)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_set_tg_mem c;
      memcpy(&c, rec, sizeof(c));
      if (c.index >= KMTL_MAX_BUFFER_SLOTS) return KMTL_ERR_INVAL;
      break;
    }

    case KMTL_CMD_DISPATCH_THREADGROUPS:
    case KMTL_CMD_DISPATCH_THREADS: {
      if (enc != ENC_COMPUTE || !has_compute_pso || hdr.size < sizeof(struct kmtl_cmd_dispatch)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_dispatch c;
      memcpy(&c, rec, sizeof(c));
      if (c.tx == 0ULL || c.ty == 0ULL || c.tz == 0ULL) return KMTL_ERR_INVAL;
      int32_t hrc = add_bound_compute_hazards(out_hazards, hmap, &comp_slot_dirty, bound_comp_bufs,
                                              bound_comp_offs, bound_comp_lens);
      if (hrc != KMTL_OK) return hrc;
      break;
    }

    case KMTL_CMD_DISPATCH_INDIRECT: {
      if (enc != ENC_COMPUTE || !has_compute_pso ||
          hdr.size < sizeof(struct kmtl_cmd_dispatch_indirect)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_dispatch_indirect c;
      memcpy(&c, rec, sizeof(c));
      uint64_t blen = 0ULL;
      if (!lookup->buf_lookup(lookup->ctx, lookup->client_id, c.buf_handle, &blen)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      if (!check_buf_range(blen, c.offset, 12ULL)) return KMTL_ERR_INVAL;
      int32_t hrc = hazard_map_add(out_hazards, hmap, c.buf_handle, false, c.offset, 12ULL,
                                   KMTL_STAGE_COMPUTE, false);
      if (hrc != KMTL_OK) return hrc;
      hrc = add_bound_compute_hazards(out_hazards, hmap, &comp_slot_dirty, bound_comp_bufs,
                                      bound_comp_offs, bound_comp_lens);
      if (hrc != KMTL_OK) return hrc;
      break;
    }

    case KMTL_CMD_MEMORY_BARRIER:
      if ((enc != ENC_COMPUTE && enc != ENC_RENDER) || hdr.size < sizeof(struct kmtl_cmd_barrier)) {
        return KMTL_ERR_INVAL;
      }
      break;

    case KMTL_CMD_SET_COMPUTE_TEXTURE:
    case KMTL_CMD_SET_VERTEX_TEXTURE:
    case KMTL_CMD_SET_FRAGMENT_TEXTURE: {
      if (hdr.size < sizeof(struct kmtl_cmd_set_texture)) return KMTL_ERR_INVAL;
      struct kmtl_cmd_set_texture c;
      memcpy(&c, rec, sizeof(c));
      if (c.index >= KMTL_MAX_TEXTURE_SLOTS) return KMTL_ERR_INVAL;
      if (hdr.op == KMTL_CMD_SET_COMPUTE_TEXTURE && enc != ENC_COMPUTE) return KMTL_ERR_INVAL;
      if (hdr.op != KMTL_CMD_SET_COMPUTE_TEXTURE && enc != ENC_RENDER) return KMTL_ERR_INVAL;
      if (c.tex_handle != 0ULL) {
        if (!lookup->tex_lookup(lookup->ctx, lookup->client_id, c.tex_handle)) {
          return KMTL_ERR_INVALID_HANDLE;
        }
        if (lookup->tex_info_lookup) {
          kmtl_cmd_tex_info_t ti;
          if (lookup->tex_info_lookup(lookup->ctx, lookup->client_id, c.tex_handle, &ti) &&
              ti.desc.storage_mode == KMTL_STORAGE_MODE_MEMORYLESS) {
            return KMTL_ERR_INVAL;
          }
        }
        uint32_t stg = (hdr.op == KMTL_CMD_SET_COMPUTE_TEXTURE)
                           ? KMTL_STAGE_COMPUTE
                           : (hdr.op == KMTL_CMD_SET_VERTEX_TEXTURE ? KMTL_STAGE_VERTEX
                                                                    : KMTL_STAGE_FRAGMENT);
        int32_t hrc = hazard_map_add(out_hazards, hmap, c.tex_handle, true, 0ULL, 0ULL, stg,
                                     hdr.op == KMTL_CMD_SET_COMPUTE_TEXTURE);
        if (hrc != KMTL_OK) return hrc;
      }
      break;
    }

    case KMTL_CMD_SET_COMPUTE_SAMPLER:
    case KMTL_CMD_SET_VERTEX_SAMPLER:
    case KMTL_CMD_SET_FRAGMENT_SAMPLER: {
      if (hdr.size < sizeof(struct kmtl_cmd_set_sampler)) return KMTL_ERR_INVAL;
      struct kmtl_cmd_set_sampler c;
      memcpy(&c, rec, sizeof(c));
      if (c.index >= KMTL_MAX_SAMPLER_SLOTS) return KMTL_ERR_INVAL;
      if (c.sampler_handle != 0ULL && lookup->sampler_lookup &&
          !lookup->sampler_lookup(lookup->ctx, lookup->client_id, c.sampler_handle)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      break;
    }

    case KMTL_CMD_BLIT_COPY_BUFFER: {
      if (enc != ENC_BLIT || hdr.size < sizeof(struct kmtl_cmd_blit_copy)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_blit_copy c;
      memcpy(&c, rec, sizeof(c));
      uint64_t slen = 0ULL, dlen = 0ULL;
      if (!lookup->buf_lookup(lookup->ctx, lookup->client_id, c.src_handle, &slen) ||
          !lookup->buf_lookup(lookup->ctx, lookup->client_id, c.dst_handle, &dlen)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      if (!check_buf_range(slen, c.src_offset, c.size) ||
          !check_buf_range(dlen, c.dst_offset, c.size) ||
          (c.src_handle == c.dst_handle && c.size > 0ULL &&
           c.src_offset < c.dst_offset + c.size && c.dst_offset < c.src_offset + c.size)) {
        return KMTL_ERR_INVAL;
      }
      int32_t hrc = hazard_map_add(out_hazards, hmap, c.src_handle, false, c.src_offset, c.size,
                                   KMTL_STAGE_BLIT, false);
      if (hrc != KMTL_OK) return hrc;
      hrc = hazard_map_add(out_hazards, hmap, c.dst_handle, false, c.dst_offset, c.size,
                           KMTL_STAGE_BLIT, true);
      if (hrc != KMTL_OK) return hrc;
      break;
    }

    case KMTL_CMD_BLIT_FILL_BUFFER: {
      if (enc != ENC_BLIT || hdr.size < sizeof(struct kmtl_cmd_blit_fill)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_blit_fill c;
      memcpy(&c, rec, sizeof(c));
      uint64_t dlen = 0ULL;
      if (!lookup->buf_lookup(lookup->ctx, lookup->client_id, c.dst_handle, &dlen)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      if (!check_buf_range(dlen, c.offset, c.size)) return KMTL_ERR_INVAL;
      int32_t hrc = hazard_map_add(out_hazards, hmap, c.dst_handle, false, c.offset, c.size,
                                   KMTL_STAGE_BLIT, true);
      if (hrc != KMTL_OK) return hrc;
      break;
    }

    case KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE:
    case KMTL_CMD_BLIT_COPY_TEXTURE_TO_BUFFER: {
      if (enc != ENC_BLIT || hdr.size < sizeof(struct kmtl_cmd_blit_buf_tex)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_blit_buf_tex c;
      memcpy(&c, rec, sizeof(c));
      uint64_t blen = 0ULL;
      if (!lookup->buf_lookup(lookup->ctx, lookup->client_id, c.buf_handle, &blen) ||
          !lookup->tex_lookup(lookup->ctx, lookup->client_id, c.tex_handle)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      if (c.buf_offset > blen || c.w == 0u || c.h == 0u || c.d == 0u) return KMTL_ERR_INVAL;
      uint64_t need_bytes = blen - c.buf_offset;
      if (lookup->tex_desc_lookup) {
        struct kmtl_texture_desc td;
        if (!lookup->tex_desc_lookup(lookup->ctx, lookup->client_id, c.tex_handle, &td)) {
          return KMTL_ERR_INVALID_HANDLE;
        }
        if (td.sample_count > 1u) return KMTL_ERR_INVAL;
        uint32_t abpp = 0u;
        (void)kmtl_texture_resolve_xfer_aspect(td.pixel_format, c.options, &abpp);
        if (abpp == 0u ||
            !kmtl_texture_validate_xfer_layout(&td, abpp, c.slice, c.level, c.ox, c.oy, c.oz,
                                               c.w, c.h, c.d, c.bytes_per_row, c.bytes_per_image,
                                               blen - c.buf_offset, NULL, NULL, &need_bytes)) {
          return KMTL_ERR_INVAL;
        }
      }
      bool b2t = (hdr.op == KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE);
      if (b2t && lookup->tex_info_lookup) {
        kmtl_cmd_tex_info_t ti;
        if (lookup->tex_info_lookup(lookup->ctx, lookup->client_id, c.tex_handle, &ti) &&
            ti.is_iosurf_import && ti.grant_usage_mask != 0u &&
            (ti.grant_usage_mask & (0x02u | 0x04u)) == 0u) {
          return KMTL_ERR_PERM;
        }
      }
      int32_t hrc = hazard_map_add(out_hazards, hmap, c.buf_handle, false, c.buf_offset, need_bytes,
                                   KMTL_STAGE_BLIT, !b2t);
      if (hrc != KMTL_OK) return hrc;
      hrc = hazard_map_add(out_hazards, hmap, c.tex_handle, true, 0ULL, 0ULL, KMTL_STAGE_BLIT, b2t);
      if (hrc != KMTL_OK) return hrc;
      break;
    }

    case KMTL_CMD_BLIT_COPY_TEXTURE_TO_TEXTURE: {
      if (enc != ENC_BLIT || hdr.size < sizeof(struct kmtl_cmd_blit_tex_tex)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_blit_tex_tex c;
      memcpy(&c, rec, sizeof(c));
      if (!lookup->tex_lookup(lookup->ctx, lookup->client_id, c.src_handle) ||
          !lookup->tex_lookup(lookup->ctx, lookup->client_id, c.dst_handle)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      if (c.w == 0u || c.h == 0u || c.d == 0u) return KMTL_ERR_INVAL;
      if (lookup->tex_desc_lookup) {
        struct kmtl_texture_desc std, dtd;
        if (!lookup->tex_desc_lookup(lookup->ctx, lookup->client_id, c.src_handle, &std) ||
            !lookup->tex_desc_lookup(lookup->ctx, lookup->client_id, c.dst_handle, &dtd)) {
          return KMTL_ERR_INVALID_HANDLE;
        }
        uint32_t s_samp = std.sample_count ? std.sample_count : 1u;
        uint32_t d_samp = dtd.sample_count ? dtd.sample_count : 1u;
        if (s_samp != d_samp) return KMTL_ERR_INVAL;
        uint32_t sbpp = 0u, dbpp = 0u;
        (void)kmtl_texture_resolve_xfer_aspect(std.pixel_format, 0u, &sbpp);
        (void)kmtl_texture_resolve_xfer_aspect(dtd.pixel_format, 0u, &dbpp);
        if (sbpp == 0u || sbpp != dbpp ||
            !kmtl_texture_validate_xfer_layout(&std, sbpp, c.src_slice, c.src_level, c.src_x,
                                               c.src_y, c.src_z, c.w, c.h, c.d, 0ULL, 0ULL,
                                               UINT64_MAX, NULL, NULL, NULL) ||
            !kmtl_texture_validate_xfer_layout(&dtd, dbpp, c.dst_slice, c.dst_level, c.dst_x,
                                               c.dst_y, c.dst_z, c.w, c.h, c.d, 0ULL, 0ULL,
                                               UINT64_MAX, NULL, NULL, NULL)) {
          return KMTL_ERR_INVAL;
        }
      }
      if (lookup->tex_info_lookup) {
        kmtl_cmd_tex_info_t dti;
        if (lookup->tex_info_lookup(lookup->ctx, lookup->client_id, c.dst_handle, &dti) &&
            dti.is_iosurf_import && dti.grant_usage_mask != 0u &&
            (dti.grant_usage_mask & (0x02u | 0x04u)) == 0u) {
          return KMTL_ERR_PERM;
        }
      }
      int32_t hrc = hazard_map_add(out_hazards, hmap, c.src_handle, true, 0ULL, 0ULL,
                                   KMTL_STAGE_BLIT, false);
      if (hrc != KMTL_OK) return hrc;
      hrc = hazard_map_add(out_hazards, hmap, c.dst_handle, true, 0ULL, 0ULL, KMTL_STAGE_BLIT,
                           true);
      if (hrc != KMTL_OK) return hrc;
      break;
    }

    case KMTL_CMD_BLIT_GENERATE_MIPMAPS: {
      if (enc != ENC_BLIT || hdr.size < sizeof(struct kmtl_cmd_blit_gen_mipmaps)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_blit_gen_mipmaps c;
      memcpy(&c, rec, sizeof(c));
      if (!lookup->tex_lookup(lookup->ctx, lookup->client_id, c.tex_handle)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      if (lookup->tex_info_lookup) {
        kmtl_cmd_tex_info_t ti;
        if (lookup->tex_info_lookup(lookup->ctx, lookup->client_id, c.tex_handle, &ti) &&
            ti.is_iosurf_import && ti.grant_usage_mask != 0u &&
            (ti.grant_usage_mask & (0x02u | 0x04u)) == 0u) {
          return KMTL_ERR_PERM;
        }
      }
      int32_t hrc = hazard_map_add(out_hazards, hmap, c.tex_handle, true, 0ULL, 0ULL,
                                   KMTL_STAGE_BLIT, true);
      if (hrc != KMTL_OK) return hrc;
      break;
    }

    case KMTL_CMD_SET_RENDER_PIPELINE: {
      if (enc != ENC_RENDER || hdr.size < sizeof(struct kmtl_cmd_set_pipeline)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_set_pipeline c;
      memcpy(&c, rec, sizeof(c));
      if (!lookup->pso_lookup(lookup->ctx, lookup->client_id, c.pso_handle, true)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      has_render_pso = true;
      break;
    }

    case KMTL_CMD_SET_DEPTH_STENCIL_STATE: {
      if (enc != ENC_RENDER || hdr.size < sizeof(struct kmtl_cmd_set_state)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_set_state c;
      memcpy(&c, rec, sizeof(c));
      if (c.state_handle != 0ULL && lookup->ds_lookup &&
          !lookup->ds_lookup(lookup->ctx, lookup->client_id, c.state_handle)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      break;
    }

    case KMTL_CMD_SET_VERTEX_BUFFER:
    case KMTL_CMD_SET_FRAGMENT_BUFFER: {
      if (enc != ENC_RENDER || hdr.size < sizeof(struct kmtl_cmd_set_buffer)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_set_buffer c;
      memcpy(&c, rec, sizeof(c));
      if (c.index >= KMTL_MAX_BUFFER_SLOTS) return KMTL_ERR_INVAL;
      uint64_t *slot_arr = (hdr.op == KMTL_CMD_SET_VERTEX_BUFFER) ? bound_vtx_bufs : bound_frag_bufs;
      if (c.buf_handle == 0ULL) {
        slot_arr[c.index] = 0ULL;
      } else {
        uint64_t blen = 0ULL;
        if (!lookup->buf_lookup(lookup->ctx, lookup->client_id, c.buf_handle, &blen)) {
          return KMTL_ERR_INVALID_HANDLE;
        }
        if (c.offset > blen) return KMTL_ERR_INVAL;
        slot_arr[c.index] = c.buf_handle;
        uint32_t stg = (hdr.op == KMTL_CMD_SET_VERTEX_BUFFER) ? KMTL_STAGE_VERTEX
                                                              : KMTL_STAGE_FRAGMENT;
        int32_t hrc = hazard_map_add(out_hazards, hmap, c.buf_handle, false, c.offset,
                                     blen - c.offset, stg, true);
        if (hrc != KMTL_OK) return hrc;
      }
      break;
    }

    case KMTL_CMD_SET_VERTEX_BUFFER_OFFSET:
    case KMTL_CMD_SET_FRAGMENT_BUFFER_OFFSET: {
      if (enc != ENC_RENDER || hdr.size < sizeof(struct kmtl_cmd_set_buffer_offset)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_set_buffer_offset c;
      memcpy(&c, rec, sizeof(c));
      uint64_t *slot_arr =
          (hdr.op == KMTL_CMD_SET_VERTEX_BUFFER_OFFSET) ? bound_vtx_bufs : bound_frag_bufs;
      if (c.index >= KMTL_MAX_BUFFER_SLOTS || slot_arr[c.index] == 0ULL) {
        return KMTL_ERR_INVAL;
      }
      uint64_t blen = 0ULL;
      if (!lookup->buf_lookup(lookup->ctx, lookup->client_id, slot_arr[c.index], &blen)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      if (c.offset > blen) return KMTL_ERR_INVAL;
      uint32_t stg = (hdr.op == KMTL_CMD_SET_VERTEX_BUFFER_OFFSET) ? KMTL_STAGE_VERTEX
                                                                   : KMTL_STAGE_FRAGMENT;
      int32_t hrc = hazard_map_add(out_hazards, hmap, slot_arr[c.index], false, c.offset,
                                   blen - c.offset, stg, true);
      if (hrc != KMTL_OK) return hrc;
      break;
    }

    case KMTL_CMD_SET_VIEWPORT:
      if (enc != ENC_RENDER || hdr.size < sizeof(struct kmtl_cmd_set_viewport)) {
        return KMTL_ERR_INVAL;
      }
      break;
    case KMTL_CMD_SET_VIEWPORTS: {
      if (enc != ENC_RENDER || hdr.size < sizeof(struct kmtl_cmd_set_viewports)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_set_viewports c;
      memcpy(&c, rec, sizeof(c));
      if (c.count == 0u || c.count > KMTL_MAX_VIEWPORTS ||
          sizeof(c) + (size_t)c.count * sizeof(struct kmtl_viewport_data) > hdr.size) {
        return KMTL_ERR_INVAL;
      }
      break;
    }
    case KMTL_CMD_SET_SCISSOR_RECT:
      if (enc != ENC_RENDER || hdr.size < sizeof(struct kmtl_cmd_set_scissor)) {
        return KMTL_ERR_INVAL;
      }
      break;
    case KMTL_CMD_SET_SCISSOR_RECTS: {
      if (enc != ENC_RENDER || hdr.size < sizeof(struct kmtl_cmd_set_scissors)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_set_scissors c;
      memcpy(&c, rec, sizeof(c));
      if (c.count == 0u || c.count > KMTL_MAX_SCISSORS ||
          sizeof(c) + (size_t)c.count * sizeof(struct kmtl_scissor_data) > hdr.size) {
        return KMTL_ERR_INVAL;
      }
      break;
    }
    case KMTL_CMD_SET_CULL_MODE:
    case KMTL_CMD_SET_FRONT_FACING_WINDING:
    case KMTL_CMD_SET_TRIANGLE_FILL_MODE:
    case KMTL_CMD_SET_DEPTH_CLIP_MODE:
    case KMTL_CMD_SET_STENCIL_REF:
      if (enc != ENC_RENDER || hdr.size < sizeof(struct kmtl_cmd_set_u32)) return KMTL_ERR_INVAL;
      break;
    case KMTL_CMD_SET_DEPTH_BIAS:
      if (enc != ENC_RENDER || hdr.size < sizeof(struct kmtl_cmd_set_depth_bias)) {
        return KMTL_ERR_INVAL;
      }
      break;
    case KMTL_CMD_SET_BLEND_COLOR:
      if (enc != ENC_RENDER || hdr.size < sizeof(struct kmtl_cmd_set_blend_color)) {
        return KMTL_ERR_INVAL;
      }
      break;
    case KMTL_CMD_SET_VISIBILITY_RESULT_MODE: {
      if (enc != ENC_RENDER || hdr.size < sizeof(struct kmtl_cmd_set_visibility_mode)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_set_visibility_mode c;
      memcpy(&c, rec, sizeof(c));
      if (c.mode != KMTL_VISIBILITY_MODE_DISABLED) {
        uint64_t blen = 0ULL;
        if (!lookup->buf_lookup(lookup->ctx, lookup->client_id, c.buf_handle, &blen)) {
          return KMTL_ERR_INVALID_HANDLE;
        }
        if ((c.offset & 7ULL) != 0ULL || !check_buf_range(blen, c.offset, 8ULL)) {
          return KMTL_ERR_INVAL;
        }
        int32_t hrc = hazard_map_add(out_hazards, hmap, c.buf_handle, false, c.offset, 8ULL,
                                     KMTL_STAGE_FRAGMENT, true);
        if (hrc != KMTL_OK) return hrc;
      }
      break;
    }

    case KMTL_CMD_DRAW_PRIMITIVES:
      if (enc != ENC_RENDER || !has_render_pso ||
          hdr.size < sizeof(struct kmtl_cmd_draw_primitives)) {
        return KMTL_ERR_INVAL;
      }
      break;

    case KMTL_CMD_DRAW_INDEXED_PRIMITIVES: {
      if (enc != ENC_RENDER || !has_render_pso ||
          hdr.size < sizeof(struct kmtl_cmd_draw_indexed)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_draw_indexed c;
      memcpy(&c, rec, sizeof(c));
      uint64_t blen = 0ULL;
      if (!lookup->buf_lookup(lookup->ctx, lookup->client_id, c.index_buf_handle, &blen)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      if (c.index_buf_offset > blen) return KMTL_ERR_INVAL;
      int32_t hrc = hazard_map_add(out_hazards, hmap, c.index_buf_handle, false, c.index_buf_offset,
                                   blen - c.index_buf_offset, KMTL_STAGE_VERTEX, false);
      if (hrc != KMTL_OK) return hrc;
      break;
    }

    case KMTL_CMD_DRAW_PRIMITIVES_INDIRECT: {
      if (enc != ENC_RENDER || !has_render_pso ||
          hdr.size < sizeof(struct kmtl_cmd_draw_indirect)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_draw_indirect c;
      memcpy(&c, rec, sizeof(c));
      uint64_t blen = 0ULL;
      if (!lookup->buf_lookup(lookup->ctx, lookup->client_id, c.buf_handle, &blen)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      if (!check_buf_range(blen, c.buf_offset, 16ULL)) return KMTL_ERR_INVAL;
      int32_t hrc = hazard_map_add(out_hazards, hmap, c.buf_handle, false, c.buf_offset, 16ULL,
                                   KMTL_STAGE_VERTEX, false);
      if (hrc != KMTL_OK) return hrc;
      break;
    }

    case KMTL_CMD_DRAW_INDEXED_PRIMITIVES_INDIRECT: {
      if (enc != ENC_RENDER || !has_render_pso ||
          hdr.size < sizeof(struct kmtl_cmd_draw_indexed_indirect)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_draw_indexed_indirect c;
      memcpy(&c, rec, sizeof(c));
      uint64_t ilen = 0ULL, indlen = 0ULL;
      if (!lookup->buf_lookup(lookup->ctx, lookup->client_id, c.index_buf_handle, &ilen) ||
          !lookup->buf_lookup(lookup->ctx, lookup->client_id, c.indirect_buf_handle, &indlen)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      if (c.index_buf_offset > ilen || !check_buf_range(indlen, c.indirect_buf_offset, 20ULL)) {
        return KMTL_ERR_INVAL;
      }
      int32_t hrc = hazard_map_add(out_hazards, hmap, c.index_buf_handle, false, c.index_buf_offset,
                                   ilen - c.index_buf_offset, KMTL_STAGE_VERTEX, false);
      if (hrc != KMTL_OK) return hrc;
      hrc = hazard_map_add(out_hazards, hmap, c.indirect_buf_handle, false, c.indirect_buf_offset,
                           20ULL, KMTL_STAGE_VERTEX, false);
      if (hrc != KMTL_OK) return hrc;
      break;
    }

    case KMTL_CMD_PRESENT_DRAWABLE: {
      if (!lookup->surface_lookup) return KMTL_ERR_UNSUPP;
      if (enc != ENC_NONE || hdr.size < sizeof(struct kmtl_cmd_present_drawable)) {
        return KMTL_ERR_INVAL;
      }
      if (++present_count > 1u) return KMTL_ERR_INVAL;
      struct kmtl_cmd_present_drawable c;
      memcpy(&c, rec, sizeof(c));
      if (!lookup->surface_lookup(lookup->ctx, lookup->client_id, c.surface_handle,
                                  c.drawable_id)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      break;
    }

    case KMTL_CMD_BUILD_ACCEL_STRUCT: {
      if (enc != ENC_ACCEL || hdr.size < sizeof(struct kmtl_cmd_build_accel_struct)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_build_accel_struct c;
      memcpy(&c, rec, sizeof(c));
      if (lookup->accel_lookup &&
          !lookup->accel_lookup(lookup->ctx, lookup->client_id, c.dst_as_handle)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      uint64_t slen = 0ULL;
      if (!lookup->buf_lookup(lookup->ctx, lookup->client_id, c.scratch_buf_handle, &slen) ||
          c.scratch_buf_offset > slen) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      int32_t hrc = hazard_map_add(out_hazards, hmap, c.scratch_buf_handle, false,
                                   c.scratch_buf_offset, slen - c.scratch_buf_offset,
                                   KMTL_STAGE_COMPUTE, true);
      if (hrc != KMTL_OK) return hrc;
      if (c.desc.kind == KMTL_AS_KIND_BOTTOM) {
        if (c.desc.geometry_count == 0u || c.desc.geometry_count > KMTL_MAX_AS_GEOMETRIES) {
          return KMTL_ERR_INVAL;
        }
        size_t need = sizeof(c) + (size_t)c.desc.geometry_count * sizeof(struct kmtl_accel_tri_geom);
        if (hdr.size < need) return KMTL_ERR_INVAL;
        for (uint32_t gi = 0u; gi < c.desc.geometry_count; gi++) {
          struct kmtl_accel_tri_geom g;
          memcpy(&g, rec + sizeof(c) + (size_t)gi * sizeof(g), sizeof(g));
          uint64_t vlen = 0ULL;
          if (!lookup->buf_lookup(lookup->ctx, lookup->client_id, g.vertex_buf_handle, &vlen) ||
              g.vertex_buf_offset > vlen) {
            return KMTL_ERR_INVALID_HANDLE;
          }
          hrc = hazard_map_add(out_hazards, hmap, g.vertex_buf_handle, false, g.vertex_buf_offset,
                               vlen - g.vertex_buf_offset, KMTL_STAGE_COMPUTE, false);
          if (hrc != KMTL_OK) return hrc;
          if (g.index_buf_handle != 0ULL) {
            uint64_t ilen = 0ULL;
            if (!lookup->buf_lookup(lookup->ctx, lookup->client_id, g.index_buf_handle, &ilen) ||
                g.index_buf_offset > ilen) {
              return KMTL_ERR_INVALID_HANDLE;
            }
            hrc = hazard_map_add(out_hazards, hmap, g.index_buf_handle, false, g.index_buf_offset,
                                 ilen - g.index_buf_offset, KMTL_STAGE_COMPUTE, false);
            if (hrc != KMTL_OK) return hrc;
          }
          if (g.transform_buf_handle != 0ULL) {
            uint64_t tlen = 0ULL;
            if (!lookup->buf_lookup(lookup->ctx, lookup->client_id, g.transform_buf_handle, &tlen) ||
                g.transform_buf_offset > tlen) {
              return KMTL_ERR_INVALID_HANDLE;
            }
            hrc = hazard_map_add(out_hazards, hmap, g.transform_buf_handle, false,
                                 g.transform_buf_offset, tlen - g.transform_buf_offset,
                                 KMTL_STAGE_COMPUTE, false);
            if (hrc != KMTL_OK) return hrc;
          }
        }
      } else if (c.desc.kind == KMTL_AS_KIND_TOP) {
        if (c.desc.instance_count > KMTL_MAX_AS_INSTANCES ||
            c.desc.blas_count > KMTL_MAX_AS_BLAS_REFS) {
          return KMTL_ERR_INVAL;
        }
        size_t need = sizeof(c) + (size_t)c.desc.blas_count * sizeof(uint64_t);
        if (hdr.size < need) return KMTL_ERR_INVAL;
        if (c.desc.instance_count > 0u) {
          uint64_t iblen = 0ULL;
          if (!lookup->buf_lookup(lookup->ctx, lookup->client_id, c.desc.instance_buf_handle,
                                  &iblen) ||
              c.desc.instance_buf_offset > iblen) {
            return KMTL_ERR_INVALID_HANDLE;
          }
          hrc = hazard_map_add(out_hazards, hmap, c.desc.instance_buf_handle, false,
                               c.desc.instance_buf_offset, iblen - c.desc.instance_buf_offset,
                               KMTL_STAGE_COMPUTE, false);
          if (hrc != KMTL_OK) return hrc;
        }
        for (uint32_t bi = 0u; bi < c.desc.blas_count; bi++) {
          uint64_t bh = 0ULL;
          memcpy(&bh, rec + sizeof(c) + (size_t)bi * sizeof(uint64_t), sizeof(bh));
          if (lookup->accel_lookup && !lookup->accel_lookup(lookup->ctx, lookup->client_id, bh)) {
            return KMTL_ERR_INVALID_HANDLE;
          }
        }
      } else {
        return KMTL_ERR_INVAL;
      }
      break;
    }

    case KMTL_CMD_SET_COMPUTE_ACCEL_STRUCT: {
      if (enc != ENC_COMPUTE || hdr.size < sizeof(struct kmtl_cmd_set_accel_struct)) {
        return KMTL_ERR_INVAL;
      }
      struct kmtl_cmd_set_accel_struct c;
      memcpy(&c, rec, sizeof(c));
      if (c.index >= KMTL_MAX_BUFFER_SLOTS) return KMTL_ERR_INVAL;
      if (c.as_handle != 0ULL && lookup->accel_lookup &&
          !lookup->accel_lookup(lookup->ctx, lookup->client_id, c.as_handle)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      break;
    }

    case KMTL_CMD_USE_HEAP:
      /* Fail closed until host heap create/membership/alias opcodes exist. */
      return KMTL_ERR_UNSUPP;

    case KMTL_CMD_USE_RESOURCE: {
      if ((enc != ENC_COMPUTE && enc != ENC_RENDER) ||
          hdr.size != sizeof(struct kmtl_cmd_use_resource) || hdr.flags != 0u) {
        return KMTL_ERR_INVAL;
      }
      if (++total_use_decls > KMTL_MAX_USE_RESOURCES_PER_CB) return KMTL_ERR_NOSPC;
      struct kmtl_cmd_use_resource c;
      memcpy(&c, rec, sizeof(c));
      if (c.reserved != 0u || c.handle == 0ULL) return KMTL_ERR_INVAL;
      if (c.kind == KMTL_RES_KIND_HEAP) return KMTL_ERR_UNSUPP;
      if (c.kind != KMTL_RES_KIND_BUFFER && c.kind != KMTL_RES_KIND_TEXTURE &&
          c.kind != KMTL_RES_KIND_ACCEL_STRUCT) {
        return KMTL_ERR_INVAL;
      }
      const uint32_t k_valid_usage =
          KMTL_RES_USAGE_READ | KMTL_RES_USAGE_WRITE | KMTL_RES_USAGE_SAMPLE;
      if (c.usage == 0u || (c.usage & ~k_valid_usage) != 0u) return KMTL_ERR_INVAL;
      uint32_t eff_stages = c.stages;
      if (enc == ENC_COMPUTE) {
        if (eff_stages == 0u) eff_stages = KMTL_RES_STAGE_COMPUTE;
        if ((eff_stages & ~KMTL_RES_STAGE_COMPUTE) != 0u) return KMTL_ERR_INVAL;
      } else {
        const uint32_t k_render_stages = KMTL_RES_STAGE_VERTEX | KMTL_RES_STAGE_FRAGMENT;
        if (eff_stages == 0u) eff_stages = k_render_stages;
        if ((eff_stages & ~k_render_stages) != 0u) return KMTL_ERR_INVAL;
      }
      uint32_t h_stage = 0u;
      if (eff_stages & KMTL_RES_STAGE_COMPUTE) h_stage |= KMTL_STAGE_COMPUTE;
      if (eff_stages & KMTL_RES_STAGE_VERTEX) h_stage |= KMTL_STAGE_VERTEX;
      if (eff_stages & KMTL_RES_STAGE_FRAGMENT) h_stage |= KMTL_STAGE_FRAGMENT;
      bool is_write = (c.usage & KMTL_RES_USAGE_WRITE) != 0u;

      if (c.kind == KMTL_RES_KIND_BUFFER) {
        uint64_t blen = 0ULL;
        if (!lookup->buf_lookup(lookup->ctx, lookup->client_id, c.handle, &blen)) {
          return KMTL_ERR_INVALID_HANDLE;
        }
        int32_t hrc = hazard_map_add(out_hazards, hmap, c.handle, false, 0ULL, blen, h_stage,
                                     is_write);
        if (hrc != KMTL_OK) return hrc;
      } else if (c.kind == KMTL_RES_KIND_TEXTURE) {
        if (!lookup->tex_lookup(lookup->ctx, lookup->client_id, c.handle)) {
          return KMTL_ERR_INVALID_HANDLE;
        }
        if (lookup->tex_info_lookup) {
          kmtl_cmd_tex_info_t ti;
          if (lookup->tex_info_lookup(lookup->ctx, lookup->client_id, c.handle, &ti) &&
              ti.is_iosurf_import && ti.grant_usage_mask != 0u) {
            if (is_write && (ti.grant_usage_mask & 0x02u) == 0u) return KMTL_ERR_PERM;
            if ((c.usage & (KMTL_RES_USAGE_READ | KMTL_RES_USAGE_SAMPLE)) != 0u &&
                (ti.grant_usage_mask & (0x01u | 0x02u)) == 0u) {
              return KMTL_ERR_PERM;
            }
          }
        }
        int32_t hrc = hazard_map_add(out_hazards, hmap, c.handle, true, 0ULL, 0ULL, h_stage,
                                     is_write);
        if (hrc != KMTL_OK) return hrc;
      } else {
        if (!lookup->accel_lookup ||
            !lookup->accel_lookup(lookup->ctx, lookup->client_id, c.handle)) {
          return KMTL_ERR_INVALID_HANDLE;
        }
      }
      /* Enforce <= KMTL_MAX_USE_RESOURCES_PER_ENC distinct resident views per encoder. */
      uint64_t view_key = (c.handle & 0x3FFFFFFFFFFFFFFFULL) | ((uint64_t)c.kind << 62);
      bool seen_view = false;
      for (uint32_t vi = 0u; vi < enc_use_views; vi++) {
        if (enc_use_keys[vi] == view_key) { seen_view = true; break; }
      }
      if (!seen_view) {
        if (enc_use_views >= KMTL_MAX_USE_RESOURCES_PER_ENC) return KMTL_ERR_NOSPC;
        enc_use_keys[enc_use_views++] = view_key;
      }
      if (out_residencies &&
          !kmtl_residency_set_add(out_residencies, c.handle, c.kind, c.usage, eff_stages,
                                  enc_idx - 1u)) {
        return KMTL_ERR_NOMEM;
      }
      break;
    }

    default:
      return KMTL_ERR_INVAL;
    }

    pos += hdr.size;
  }

  if (enc != ENC_NONE) return KMTL_ERR_INVAL;
  return KMTL_OK;
}

int32_t kmtl_cmd_validate_and_extract_ex(const uint8_t *cmd_bytes,
                                         size_t cmd_len,
                                         const kmtl_cmd_lookup_t *lookup,
                                         kmtl_gpu_hazard_set_t *out_hazards,
                                         kmtl_gpu_residency_set_t *out_residencies) {
  if (!lookup || !lookup->buf_lookup || !lookup->tex_lookup || !lookup->pso_lookup) {
    return KMTL_ERR_INVAL;
  }
  if (cmd_len > KMTL_MAX_CMD_PAYLOAD) return KMTL_ERR_INVAL;
  if (cmd_len > 0u && !cmd_bytes) return KMTL_ERR_INVAL;

  hazard_dedup_map_t hmap;
  hazard_map_init(&hmap);
  int32_t rc =
      kmtl_cmd_validate_inner(cmd_bytes, cmd_len, lookup, out_hazards, out_residencies, &hmap);
  hazard_map_free(&hmap);
  return rc;
}

int32_t kmtl_cmd_validate_and_extract(const uint8_t *cmd_bytes,
                                      size_t cmd_len,
                                      const kmtl_cmd_lookup_t *lookup,
                                      kmtl_gpu_hazard_set_t *out_hazards) {
  return kmtl_cmd_validate_and_extract_ex(cmd_bytes, cmd_len, lookup, out_hazards, NULL);
}
