/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_worker_internal.h"

vk_lib_blob_t *lib_blob_create(worker_t *w, uint32_t kind, const uint8_t *payload, size_t payload_len) {
  if (kind == KMST_LIB_DATA) {
    if (payload_len == 0u || payload_len > KIDO_METALLIB_MAX_BYTES) return NULL;
    if (w && (payload_len > KMTL_MAX_TOTAL_LIB_BINARY_BYTES ||
              w->total_lib_binary_bytes > KMTL_MAX_TOTAL_LIB_BINARY_BYTES - payload_len)) {
      return NULL;
    }
  } else if (kind == KMST_LIB_SOURCE) {
    if (w && (payload_len > KMTL_MAX_TOTAL_LIB_SOURCE_BYTES ||
              w->total_lib_blob_source_bytes > KMTL_MAX_TOTAL_LIB_SOURCE_BYTES - payload_len)) {
      return NULL;
    }
  } else {
    return NULL;
  }
  vk_lib_blob_t *b = calloc(1, sizeof(*b));
  if (!b) return NULL;
  if (payload_len > 0) {
    b->payload = malloc(payload_len);
    if (!b->payload) {
      free(b);
      return NULL;
    }
    memcpy(b->payload, payload, payload_len);
  }
  b->ref_count = 1u;
  b->kind = kind;
  b->payload_len = payload_len;
  kmst_sha256_tagged(kind, b->payload, b->payload_len, b->sha256);
  if (w) {
    if (kind == KMST_LIB_DATA) {
      b->sb_lib_id = ++w->next_sb_lib_id;
      if (b->sb_lib_id == 0ULL) b->sb_lib_id = ++w->next_sb_lib_id;
      w->total_lib_binary_bytes += payload_len;
    } else {
      w->total_lib_blob_source_bytes += payload_len;
    }
  }
  return b;
}

vk_lib_blob_t *lib_blob_retain(vk_lib_blob_t *b) {
  if (!b) return NULL;
  if (b->ref_count == UINT32_MAX) return NULL;
  b->ref_count++;
  return b;
}

void lib_blob_release(worker_t *w, vk_lib_blob_t *b) {
  if (!b) return;
  if (b->ref_count > 1u) {
    b->ref_count--;
    return;
  }
  if (w) {
    air_sandbox_unload_lib(w, b);
    if (b->kind == KMST_LIB_DATA) {
      if (w->total_lib_binary_bytes >= b->payload_len) w->total_lib_binary_bytes -= b->payload_len;
      else w->total_lib_binary_bytes = 0u;
    } else if (b->kind == KMST_LIB_SOURCE) {
      if (w->total_lib_blob_source_bytes >= b->payload_len) w->total_lib_blob_source_bytes -= b->payload_len;
      else w->total_lib_blob_source_bytes = 0u;
    }
  }
  kido_air2_fn_table_free(&b->fn_table);
  free(b->payload);
  free(b);
}

bool fn_spec_charge_bytes(worker_t *w, size_t extra) {
  if (!w || extra == 0u) return true;
  if (extra > KMTL_MAX_TOTAL_FN_SPIRV_BYTES ||
      w->total_fn_spirv_bytes > KMTL_MAX_TOTAL_FN_SPIRV_BYTES - extra) {
    return false;
  }
  w->total_fn_spirv_bytes += extra;
  return true;
}

void fn_spec_uncharge_bytes(worker_t *w, size_t amt) {
  if (!w || amt == 0u) return;
  if (w->total_fn_spirv_bytes >= amt) w->total_fn_spirv_bytes -= amt;
  else w->total_fn_spirv_bytes = 0u;
}

vk_fn_spec_t *fn_spec_create(worker_t *w,
                                    vk_lib_blob_t *lib_blob,
                                    const uint8_t *lib_sha_override,
                                    const char *name,
                                    const uint8_t *payload,
                                    size_t payload_len,
                                    uint32_t fn_type,
                                    bool is_binary,
                                    uint32_t binding_mask,
                                    uint32_t readonly_mask,
                                    uint32_t immediate_slot,
                                    uint32_t immediate_size,
                                    const uint32_t *spirv,
                                    size_t spirv_bytes) {
  if (payload_len > SIZE_MAX - spirv_bytes) return NULL;
  size_t charge = payload_len + (spirv ? spirv_bytes : 0u);
  if (!fn_spec_charge_bytes(w, charge)) return NULL;
  if (lib_blob && lib_blob->ref_count == UINT32_MAX) {
    fn_spec_uncharge_bytes(w, charge);
    return NULL;
  }
  vk_fn_spec_t *s = calloc(1, sizeof(*s));
  if (!s) {
    fn_spec_uncharge_bytes(w, charge);
    return NULL;
  }
  if (payload_len > 0) {
    s->payload = malloc(payload_len);
    if (!s->payload) {
      free(s);
      fn_spec_uncharge_bytes(w, charge);
      return NULL;
    }
    memcpy(s->payload, payload, payload_len);
  }
  if (spirv && spirv_bytes > 0) {
    s->spirv = malloc(spirv_bytes);
    if (!s->spirv) {
      free(s->payload);
      free(s);
      fn_spec_uncharge_bytes(w, charge);
      return NULL;
    }
    memcpy(s->spirv, spirv, spirv_bytes);
  }
  s->ref_count = 1u;
  s->lib_blob = lib_blob_retain(lib_blob);
  snprintf(s->name, sizeof(s->name), "%s", name ? name : "");
  s->payload_len = payload_len;
  s->fn_type = fn_type;
  s->is_binary = is_binary;
  s->binding_mask = binding_mask;
  s->readonly_mask = readonly_mask;
  s->immediate_slot = immediate_slot;
  s->immediate_size = immediate_size;
  s->spirv_bytes = spirv ? spirv_bytes : 0u;
  kmst_sha256_ctx_t ctx;
  uint32_t tag = 0x10u;
  uint8_t zero_h[KMST_SHA256_LEN] = {0};
  const uint8_t *lsha = lib_blob ? lib_blob->sha256 : (lib_sha_override ? lib_sha_override : zero_h);
  kmst_sha256_init(&ctx);
  kmst_sha256_update(&ctx, &tag, sizeof(tag));
  kmst_sha256_update(&ctx, lsha, KMST_SHA256_LEN);
  if (s->payload && s->payload_len > 0) kmst_sha256_update(&ctx, s->payload, s->payload_len);
  kmst_sha256_final(&ctx, s->sha256);
  return s;
}

vk_fn_spec_t *fn_spec_retain(vk_fn_spec_t *s) {
  if (!s) return NULL;
  if (s->ref_count == UINT32_MAX) return NULL;
  s->ref_count++;
  return s;
}

void fn_spec_release(worker_t *w, vk_fn_spec_t *s) {
  if (!s) return;
  if (s->ref_count > 1u) {
    s->ref_count--;
    return;
  }
  size_t uncharge = s->payload_len + (s->spirv ? s->spirv_bytes : 0u);
  fn_spec_uncharge_bytes(w, uncharge);
  lib_blob_release(w, s->lib_blob);
  free(s->varyings);
  free(s->payload);
  free(s->spirv);
  free(s);
}

bool worker_normalize_spv_draw_params(const worker_t *w,
                                      uint32_t **io_words,
                                      size_t *io_bytes,
                                      int32_t *out_err_code,
                                      const char **out_err_msg) {
  if (out_err_code) *out_err_code = KMTL_OK;
  if (out_err_msg) *out_err_msg = NULL;
  if (!w || !io_words || !*io_words || !io_bytes || *io_bytes < 20u) return true;
  if (!kido_vk_spv_uses_draw_params(*io_words, *io_bytes)) return true;
  if (!w->has_shader_draw_parameters) {
    if (out_err_code) *out_err_code = KMTL_ERR_UNSUPP;
    if (out_err_msg) *out_err_msg = "shader uses DrawParameters unsupported on this GPU";
    return false;
  }
  uint32_t *dp_words = NULL;
  size_t dp_bytes = 0u;
  if (kido_vk_spv_ensure_draw_params_cap(*io_words, *io_bytes, &dp_words, &dp_bytes)) {
    free(*io_words);
    *io_words = dp_words;
    *io_bytes = dp_bytes;
  }
  return true;
}

static void pso_fill_spec_entry(vk_pso_spec_t *ent,
                                uint32_t tx,
                                uint32_t ty,
                                uint32_t tz,
                                const VkFormat *storage_fmts,
                                bool has_tg_spec,
                                const uint32_t *tg_mem_bytes,
                                VkShaderModule spec_shader,
                                vk_pipe_state_t state,
                                VkPipeline pipe,
                                uint64_t stamp) {
  memset(ent, 0, sizeof(*ent));
  ent->tx = tx;
  ent->ty = ty;
  ent->tz = tz;
  if (storage_fmts) {
    memcpy(ent->storage_fmts, storage_fmts, sizeof(ent->storage_fmts));
  }
  ent->has_tg_spec = has_tg_spec;
  if (has_tg_spec && tg_mem_bytes) {
    memcpy(ent->tg_mem_bytes, tg_mem_bytes, sizeof(ent->tg_mem_bytes));
  }
  ent->spec_shader = spec_shader;
  ent->last_used = stamp;
  ent->state = state;
  ent->pipeline = pipe;
}

static bool pso_evict_spec_entry(worker_t *w,
                                 const vk_pipeline_t *p,
                                 vk_cmd_slot_t *slot,
                                 const vk_pso_spec_t *old_ent) {
  if (old_ent->state == VK_PIPE_STATE_PENDING) return false;
  VkPipeline old_pipe = old_ent->pipeline;
  VkShaderModule old_shader = old_ent->spec_shader;
  if (!slot) {
    if (!w || !p || p->inflight_refs > 0u) return false;
    if (old_pipe != VK_NULL_HANDLE) vkDestroyPipeline(w->device, old_pipe, NULL);
    if (old_shader != VK_NULL_HANDLE) vkDestroyShaderModule(w->device, old_shader, NULL);
    return true;
  }
  bool pushed_pipe = false;
  if (old_pipe != VK_NULL_HANDLE) {
    if (!slot_push_deferred_pipe(slot, old_pipe)) return false;
    pushed_pipe = true;
  }
  if (old_shader != VK_NULL_HANDLE) {
    if (!slot_push_deferred_shader(slot, old_shader)) {
      if (pushed_pipe && slot->n_deferred_pipes > 0u) {
        slot->n_deferred_pipes--;
      }
      return false;
    }
  }
  return true;
}

static bool pso_push_spec_lru_ex(worker_t *w,
                                 vk_pipeline_t *p,
                                 uint32_t tx,
                                 uint32_t ty,
                                 uint32_t tz,
                                 const VkFormat *storage_fmts,
                                 bool has_tg_spec,
                                 const uint32_t *tg_mem_bytes,
                                 VkShaderModule spec_shader,
                                 vk_pipe_state_t state,
                                 VkPipeline pipe,
                                 size_t max_specs,
                                 vk_cmd_slot_t *slot) {
  if (max_specs == 0u) max_specs = KMTL_DEF_MAX_PSO_SPECS;
  uint64_t stamp = ++p->spec_use_clock;
  if (has_tg_spec) {
    size_t tg_cnt = 0u;
    size_t tg_lru = 0u;
    bool have_tg_lru = false;
    for (size_t i = 0u; i < p->num_specs; i++) {
      if (!p->specs[i].has_tg_spec) continue;
      tg_cnt++;
      if (p->specs[i].state == VK_PIPE_STATE_PENDING) continue;
      if (!have_tg_lru || p->specs[i].last_used < p->specs[tg_lru].last_used) {
        tg_lru = i;
        have_tg_lru = true;
      }
    }
    if (tg_cnt >= KIDO_VK_TG_SPEC_MAX_VARIANTS) {
      if (!have_tg_lru || !pso_evict_spec_entry(w, p, slot, &p->specs[tg_lru])) return false;
      pso_fill_spec_entry(&p->specs[tg_lru], tx, ty, tz, storage_fmts, true, tg_mem_bytes,
                          spec_shader, state, pipe, stamp);
      if (state == VK_PIPE_STATE_READY) p->last_spec_idx = tg_lru;
      return true;
    }
  }
  if (p->num_specs >= max_specs) {
    if (p->num_specs == 0u) return false;
    size_t lru = SIZE_MAX;
    for (size_t i = 0u; i < p->num_specs; i++) {
      if (p->specs[i].state == VK_PIPE_STATE_PENDING) continue;
      if (lru == SIZE_MAX || p->specs[i].last_used < p->specs[lru].last_used) lru = i;
    }
    if (lru == SIZE_MAX || !pso_evict_spec_entry(w, p, slot, &p->specs[lru])) return false;
    pso_fill_spec_entry(&p->specs[lru], tx, ty, tz, storage_fmts, has_tg_spec, tg_mem_bytes,
                        spec_shader, state, pipe, stamp);
    if (state == VK_PIPE_STATE_READY) p->last_spec_idx = lru;
    return true;
  }
  if (p->num_specs == p->specs_cap) {
    size_t ncap = 0u;
    vk_pso_spec_t *ns = (vk_pso_spec_t *)safe_grow_array(p->specs, p->specs_cap, 8u, sizeof(*ns), &ncap, false);
    if (!ns) return false;
    p->specs = ns;
    p->specs_cap = ncap;
  }
  size_t new_idx = p->num_specs++;
  pso_fill_spec_entry(&p->specs[new_idx], tx, ty, tz, storage_fmts, has_tg_spec,
                      tg_mem_bytes, spec_shader, state, pipe, stamp);
  if (state == VK_PIPE_STATE_READY) p->last_spec_idx = new_idx;
  return true;
}

bool pso_push_spec_lru(vk_pipeline_t *p,
                              uint32_t tx,
                              uint32_t ty,
                              uint32_t tz,
                              VkPipeline pipe,
                              size_t max_specs,
                              vk_cmd_slot_t *slot) {
  return pso_push_spec_lru_ex(NULL, p, tx, ty, tz, NULL, false, NULL, VK_NULL_HANDLE,
                              VK_PIPE_STATE_READY, pipe, max_specs, slot);
}

bool pso_push_spec(vk_pipeline_t *p, uint32_t tx, uint32_t ty, uint32_t tz, VkPipeline pipe) {
  return pso_push_spec_lru(p, tx, ty, tz, pipe, KMTL_DEF_MAX_PSO_SPECS, NULL);
}

bool rpso_push_variant_state(vk_render_pipeline_t *rp,
                                    uint32_t topo_class,
                                    uint32_t fill_mode,
                                    uint32_t depth_clamp,
                                    bool uses_legacy_rp,
                                    vk_pipe_state_t state,
                                    VkPipeline pipe) {
  if (rp->num_variants >= KMTL_DEF_MAX_RPSO_VARIANTS) return false;
  if (rp->num_variants == rp->variants_cap) {
    size_t ncap = 0u;
    vk_rpso_variant_t *nv = (vk_rpso_variant_t *)safe_grow_array(
        rp->variants, rp->variants_cap, 8u, sizeof(*nv), &ncap, false);
    if (!nv) return false;
    rp->variants = nv;
    rp->variants_cap = ncap;
  }
  rp->variants[rp->num_variants++] = (vk_rpso_variant_t){
      .topo_class = topo_class,
      .fill_mode = fill_mode,
      .depth_clamp = depth_clamp,
      .uses_legacy_rp = uses_legacy_rp,
      .state = state,
      .pipeline = pipe,
  };
  return true;
}

bool rpso_push_variant(vk_render_pipeline_t *rp,
                              uint32_t topo_class,
                              uint32_t fill_mode,
                              uint32_t depth_clamp,
                              bool uses_legacy_rp,
                              VkPipeline pipe) {
  return rpso_push_variant_state(rp, topo_class, fill_mode, depth_clamp, uses_legacy_rp,
                                 VK_PIPE_STATE_READY, pipe);
}

void destroy_library_slot(worker_t *w, vk_library_t *l) {
  if (!l->active) return;
  if (l->is_binary) {
    /* Binary payload is owned by refcounted l->blob; quota releases on final blob release. */
    if (!l->blob || l->binary != l->blob->payload) {
      free(l->binary);
    }
  } else {
    size_t src_charge = l->source_len + l->macro_bytes;
    if (w->total_lib_source_bytes >= src_charge) w->total_lib_source_bytes -= src_charge;
    else w->total_lib_source_bytes = 0;
    free(l->source);
  }
  for (size_t i = 0; i < l->num_macros; i++) {
    free(l->macro_keys[i]);
    free(l->macro_vals[i]);
  }
  free(l->macro_keys);
  free(l->macro_vals);
  free(l->macros);
  lib_blob_release(w, l->blob);
  memset(l, 0, sizeof(*l));
}

void destroy_function_slot(worker_t *w, vk_function_t *f) {
  if (!f->active) return;
  /* SPIR-V words are owned by refcounted f->spec; quota releases on final spec release. */
  if (!f->spec || f->spirv != f->spec->spirv) {
    free(f->spirv);
  }
  free(f->consts);
  fn_spec_release(w, f->spec);
  memset(f, 0, sizeof(*f));
}

void destroy_pipeline_slot_now(worker_t *w, vk_pipeline_t *p) {
  if (!p->active) return;
  for (size_t i = 0; i < p->num_specs; i++) {
    if (p->specs[i].pipeline) vkDestroyPipeline(w->device, p->specs[i].pipeline, NULL);
    if (p->specs[i].spec_shader) vkDestroyShaderModule(w->device, p->specs[i].spec_shader, NULL);
  }
  free(p->specs);
  if (p->pipe_layout || p->ds_layout) {
    worker_release_comp_layout(w, p->ds_layout, p->pipe_layout);
  }
  if (p->shader) vkDestroyShaderModule(w->device, p->shader, NULL);
  free(p->consts);
  fn_spec_release(w, p->fn_spec);
  memset(p, 0, sizeof(*p));
}

void destroy_pipeline_slot(worker_t *w, vk_pipeline_t *p) {
  if (!p->active) return;
  if (p->inflight_refs > 0 || p->async_compile_refs > 0) {
    /* Keep client_id charged to quota until in-flight GPU work and async compiles finish. */
    p->pending_destroy = true;
    return;
  }
  destroy_pipeline_slot_now(w, p);
}

void destroy_render_pipeline_slot_now(worker_t *w, vk_render_pipeline_t *rp) {
  if (!rp->active) return;
  for (size_t i = 0; i < rp->num_variants; i++) {
    if (rp->variants[i].pipeline) vkDestroyPipeline(w->device, rp->variants[i].pipeline, NULL);
    if (rp->variants[i].vtx_spec_shader) {
      vkDestroyShaderModule(w->device, rp->variants[i].vtx_spec_shader, NULL);
    }
    if (rp->variants[i].frag_spec_shader) {
      vkDestroyShaderModule(w->device, rp->variants[i].frag_spec_shader, NULL);
    }
  }
  free(rp->variants);
  if (rp->pipe_layout) vkDestroyPipelineLayout(w->device, rp->pipe_layout, NULL);
  if (rp->compat_render_pass) vkDestroyRenderPass(w->device, rp->compat_render_pass, NULL);
  for (uint32_t i = 0; i < 2; i++) {
    if (rp->ds_layouts[i]) vkDestroyDescriptorSetLayout(w->device, rp->ds_layouts[i], NULL);
  }
  if (rp->vtx_shader) vkDestroyShaderModule(w->device, rp->vtx_shader, NULL);
  if (rp->frag_shader) vkDestroyShaderModule(w->device, rp->frag_shader, NULL);
  if (rp->spec_frag_shader) vkDestroyShaderModule(w->device, rp->spec_frag_shader, NULL);
  free(rp->linked_frag_spirv);
  free(rp->vtx_consts);
  free(rp->frag_consts);
  fn_spec_release(w, rp->vtx_spec);
  fn_spec_release(w, rp->frag_spec);
  free(rp->desc_payload);
  memset(rp, 0, sizeof(*rp));
}

void destroy_render_pipeline_slot(worker_t *w, vk_render_pipeline_t *rp) {
  if (!rp->active) return;
  if (rp->inflight_refs > 0 || rp->async_compile_refs > 0) {
    rp->pending_destroy = true;
    return;
  }
  destroy_render_pipeline_slot_now(w, rp);
}

static vk_pipeline_t *find_pso_by_internal_id(worker_t *w, uint64_t internal_id) {
  if (internal_id == 0ULL) return NULL;
  for (size_t i = 0u; i < w->pipelines_cap; i++) {
    if (w->pipelines[i].active && w->pipelines[i].internal_id == internal_id) {
      return &w->pipelines[i];
    }
  }
  return NULL;
}

static bool pso_resolve_spec_key(const worker_t *w,
                                 const vk_pipeline_t *p,
                                 const ptrdiff_t *comp_tex_idx,
                                 const uint32_t *comp_tg_bytes,
                                 VkFormat out_fmts[KMTL_VK_MAX_GFX_TEXTURES],
                                 uint32_t out_tg_bytes[KMTL_MAX_TG_MEM_SLOTS],
                                 bool *out_use_tg_spec,
                                 bool *out_needs_tg_growth) {
  memset(out_fmts, 0, KMTL_VK_MAX_GFX_TEXTURES * sizeof(VkFormat));
  memset(out_tg_bytes, 0, KMTL_MAX_TG_MEM_SLOTS * sizeof(uint32_t));
  *out_use_tg_spec = false;
  *out_needs_tg_growth = false;

  if (p->needs_storage_fmt_spec) {
    for (uint32_t tm = p->spv_info.storage_tex_mask[0]; tm != 0u; tm &= (tm - 1u)) {
      uint32_t ts = (uint32_t)__builtin_ctz(tm);
      if (comp_tex_idx && comp_tex_idx[ts] >= 0 && (size_t)comp_tex_idx[ts] < w->textures_cap &&
          w->textures[comp_tex_idx[ts]].active) {
        out_fmts[ts] = w->textures[comp_tex_idx[ts]].pixfmt.vk_format;
      } else {
        out_fmts[ts] = VK_FORMAT_R8G8B8A8_UNORM;
      }
    }
  }
  if (p->has_tg_spec && comp_tg_bytes) {
    bool needs_tg_growth = kido_vk_tg_spec_needs_growth(&p->tg_plan, comp_tg_bytes);
    bool use_tg_spec = false;
    if (p->fn_spec && p->fn_spec->spirv && p->fn_spec->spirv_bytes >= 20u) {
      kido_vk_tg_spec_resolve_key(&p->tg_plan, comp_tg_bytes,
                                  w->props.limits.maxComputeSharedMemorySize,
                                  out_tg_bytes, &use_tg_spec);
    }
    *out_needs_tg_growth = needs_tg_growth;
    *out_use_tg_spec = use_tg_spec;
    if (needs_tg_growth && !use_tg_spec) {
      /* Never fall back to an undersized base Workgroup array on TG growth requests. */
      return false;
    }
  }
  return true;
}

static bool pso_spec_entry_matches(const vk_pipeline_t *p,
                                   const vk_pso_spec_t *ent,
                                   uint32_t tx,
                                   uint32_t ty,
                                   uint32_t tz,
                                   const VkFormat cur_fmts[KMTL_VK_MAX_GFX_TEXTURES],
                                   bool use_tg_spec,
                                   const uint32_t eff_tg_bytes[KMTL_MAX_TG_MEM_SLOTS]) {
  return ent->tx == tx && ent->ty == ty && ent->tz == tz &&
         (!p->needs_storage_fmt_spec ||
          memcmp(ent->storage_fmts, cur_fmts, KMTL_VK_MAX_GFX_TEXTURES * sizeof(VkFormat)) == 0) &&
         ent->has_tg_spec == use_tg_spec &&
         (!use_tg_spec ||
          memcmp(ent->tg_mem_bytes, eff_tg_bytes, KMTL_MAX_TG_MEM_SLOTS * sizeof(uint32_t)) == 0);
}

static VkPipeline create_vk_compute_pipeline_from_desc(const worker_t *w,
                                                       const vk_pso_compile_desc_t *d,
                                                       const uint32_t *spirv_words,
                                                       size_t spirv_bytes,
                                                       VkShaderModule *out_spec_shader,
                                                       bool *out_tg_fallback) {
  if (out_spec_shader) *out_spec_shader = VK_NULL_HANDLE;
  if (out_tg_fallback) *out_tg_fallback = false;

  VkShaderModule use_shader = d->base_shader;
  VkShaderModule owned_spec_shader = VK_NULL_HANDLE;
  bool use_tg = d->use_tg_spec;

  if (d->needs_storage_fmt_spec || use_tg) {
    if (!spirv_words || spirv_bytes < 20u) {
      if (d->needs_storage_fmt_spec || d->needs_tg_growth) return VK_NULL_HANDLE;
      use_tg = false;
    } else {
      const uint32_t *cur_words = spirv_words;
      size_t cur_bytes = spirv_bytes;
      uint32_t *owned_words = NULL;
      if (d->needs_storage_fmt_spec) {
        if (!kido_vk_spv_specialize_storage_images(
                cur_words, cur_bytes, 0u, d->storage_fmts,
                w->has_storage_image_extended_formats,
                !w->has_storage_image_write_without_format,
                !w->has_storage_image_read_without_format,
                &owned_words, &cur_bytes, NULL)) {
          return VK_NULL_HANDLE;
        }
        cur_words = owned_words;
      }
      if (use_tg) {
        uint32_t *tg_words = NULL;
        size_t tg_bytes = 0u;
        if (kido_vk_spv_specialize_tg_mem(
                cur_words, cur_bytes, &d->tg_plan, d->tg_mem_bytes,
                w->props.limits.maxComputeSharedMemorySize, &tg_words, &tg_bytes)) {
          free(owned_words);
          owned_words = tg_words;
          cur_words = tg_words;
          cur_bytes = tg_bytes;
        } else {
          if (d->needs_tg_growth) {
            free(owned_words);
            return VK_NULL_HANDLE;
          }
          use_tg = false;
          if (out_tg_fallback) *out_tg_fallback = true;
        }
      }
      if (owned_words != NULL) {
        VkShaderModuleCreateInfo smci = {
            .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
            .codeSize = cur_bytes,
            .pCode = owned_words,
        };
        VkResult svr = vkCreateShaderModule(w->device, &smci, NULL, &owned_spec_shader);
        free(owned_words);
        if (svr != VK_SUCCESS || owned_spec_shader == VK_NULL_HANDLE) {
          return VK_NULL_HANDLE;
        }
        use_shader = owned_spec_shader;
      }
    }
  }
  if (use_shader == VK_NULL_HANDLE) return VK_NULL_HANDLE;

  uint32_t n_entries = 3u + d->num_consts;
  VkSpecializationMapEntry *entries = calloc(n_entries, sizeof(*entries));
  size_t data_cap = 12u + (size_t)d->num_consts * 64u;
  uint8_t *sdata = calloc(1, data_cap);
  if (!entries || !sdata) {
    free(entries);
    free(sdata);
    if (owned_spec_shader) vkDestroyShaderModule(w->device, owned_spec_shader, NULL);
    return VK_NULL_HANDLE;
  }

  uint32_t off = 0u;
  uint32_t dims[3] = {d->tx, d->ty, d->tz};
  for (uint32_t dim = 0u; dim < 3u; dim++) {
    entries[dim].constantID = AIR2_LOCAL_SIZE_ID_BASE + dim;
    entries[dim].offset = off;
    entries[dim].size = 4u;
    memcpy(sdata + off, &dims[dim], 4u);
    off += 4u;
  }
  for (uint32_t i = 0u; i < d->num_consts; i++) {
    entries[3u + i].constantID = d->consts[i].index;
    entries[3u + i].offset = off;
    if (d->consts[i].data_type == 53u) {
      VkBool32 bv = d->consts[i].value[0] ? VK_TRUE : VK_FALSE;
      entries[3u + i].size = 4u;
      memcpy(sdata + off, &bv, 4u);
      off += 4u;
    } else {
      entries[3u + i].size = d->consts[i].value_len;
      memcpy(sdata + off, d->consts[i].value, d->consts[i].value_len);
      off += d->consts[i].value_len;
    }
  }

  VkSpecializationInfo sinfo = {
      .mapEntryCount = n_entries,
      .pMapEntries = entries,
      .dataSize = off,
      .pData = sdata,
  };
  VkPipelineShaderStageRequiredSubgroupSizeCreateInfo sg_req = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_REQUIRED_SUBGROUP_SIZE_CREATE_INFO,
  };
  void *stage_pnext = NULL;
  if (w->has_subgroup_size_control &&
      (w->required_subgroup_size_stages & VK_SHADER_STAGE_COMPUTE_BIT)) {
    uint32_t req_sg = w->subgroup_size;
    bool pow2 = req_sg > 0u && (req_sg & (req_sg - 1u)) == 0u;
    bool in_range = req_sg >= w->min_subgroup_size && req_sg <= w->max_subgroup_size;
    bool fits_subgroups = true;
    if (w->max_compute_workgroup_subgroups > 0u && pow2) {
      uint64_t inv = (uint64_t)d->tx * (uint64_t)d->ty;
      if (d->tz > 0u && inv > UINT64_MAX / (uint64_t)d->tz) {
        fits_subgroups = false;
      } else {
        inv *= (uint64_t)d->tz;
        fits_subgroups = inv <= (uint64_t)req_sg * (uint64_t)w->max_compute_workgroup_subgroups;
      }
    }
    if (pow2 && in_range && fits_subgroups) {
      sg_req.requiredSubgroupSize = req_sg;
      stage_pnext = &sg_req;
    }
  }

  VkComputePipelineCreateInfo cpci = {
      .sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
      .stage = {
          .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
          .pNext = stage_pnext,
          .stage = VK_SHADER_STAGE_COMPUTE_BIT,
          .module = use_shader,
          .pName = d->entry_name[0] ? d->entry_name : "main",
          .pSpecializationInfo = &sinfo,
      },
      .layout = d->pipe_layout,
  };
  VkPipeline pipe = VK_NULL_HANDLE;
  VkResult vr = vkCreateComputePipelines(w->device, kido_vk_cache_handle(&w->pipe_cache), 1, &cpci,
                                         NULL, &pipe);
  free(entries);
  free(sdata);
  if (vr != VK_SUCCESS || pipe == VK_NULL_HANDLE) {
    if (owned_spec_shader) vkDestroyShaderModule(w->device, owned_spec_shader, NULL);
    return VK_NULL_HANDLE;
  }
  if (out_spec_shader) *out_spec_shader = owned_spec_shader;
  return pipe;
}

static bool fill_pso_compile_desc(const vk_pipeline_t *p,
                                  uint32_t tx,
                                  uint32_t ty,
                                  uint32_t tz,
                                  const VkFormat cur_fmts[KMTL_VK_MAX_GFX_TEXTURES],
                                  bool use_tg_spec,
                                  bool needs_tg_growth,
                                  const uint32_t eff_tg_bytes[KMTL_MAX_TG_MEM_SLOTS],
                                  bool deep_copy,
                                  vk_pso_compile_desc_t *out) {
  memset(out, 0, sizeof(*out));
  out->base_shader = p->shader;
  out->pipe_layout = p->pipe_layout;
  snprintf(out->entry_name, sizeof(out->entry_name), "%s",
           p->spv_info.entry_name[0] ? p->spv_info.entry_name : "main");
  out->num_consts = p->num_consts;
  out->tx = tx;
  out->ty = ty;
  out->tz = tz;
  out->needs_storage_fmt_spec = p->needs_storage_fmt_spec;
  if (p->needs_storage_fmt_spec) {
    memcpy(out->storage_fmts, cur_fmts, sizeof(out->storage_fmts));
  }
  out->use_tg_spec = use_tg_spec;
  out->needs_tg_growth = needs_tg_growth;
  if (use_tg_spec) {
    out->tg_plan = p->tg_plan;
    memcpy(out->tg_mem_bytes, eff_tg_bytes, sizeof(out->tg_mem_bytes));
  }
  if (deep_copy) {
    if (p->num_consts > 0u && p->consts) {
      out->consts = malloc(p->num_consts * sizeof(*out->consts));
      if (!out->consts) return false;
      memcpy(out->consts, p->consts, p->num_consts * sizeof(*out->consts));
    }
    if ((p->needs_storage_fmt_spec || use_tg_spec) &&
        p->fn_spec && p->fn_spec->spirv && p->fn_spec->spirv_bytes >= 20u) {
      out->spirv_copy = malloc(p->fn_spec->spirv_bytes);
      if (!out->spirv_copy) {
        free(out->consts);
        out->consts = NULL;
        return false;
      }
      memcpy(out->spirv_copy, p->fn_spec->spirv, p->fn_spec->spirv_bytes);
      out->spirv_bytes = p->fn_spec->spirv_bytes;
    }
  } else {
    out->consts = p->consts;
  }
  return true;
}

bool pso_ensure_spec_async(worker_t *w,
                           vk_pipeline_t *p,
                           uint32_t tx,
                           uint32_t ty,
                           uint32_t tz,
                           const ptrdiff_t *comp_tex_idx,
                           const uint32_t *comp_tg_bytes,
                           bool *out_pending) {
  if (out_pending) *out_pending = false;
  if (!w || !p || !p->active) return false;

  if (!p->needs_storage_fmt_spec && !p->has_tg_spec && p->last_spec_idx < p->num_specs) {
    vk_pso_spec_t *ls = &p->specs[p->last_spec_idx];
    if (ls->tx == tx && ls->ty == ty && ls->tz == tz && !ls->has_tg_spec &&
        ls->state == VK_PIPE_STATE_READY) {
      ls->last_used = ++p->spec_use_clock;
      return true;
    }
  }

  VkFormat cur_fmts[KMTL_VK_MAX_GFX_TEXTURES];
  uint32_t eff_tg_bytes[KMTL_MAX_TG_MEM_SLOTS];
  bool use_tg_spec = false;
  bool needs_tg_growth = false;
  if (!pso_resolve_spec_key(w, p, comp_tex_idx, comp_tg_bytes, cur_fmts, eff_tg_bytes,
                            &use_tg_spec, &needs_tg_growth)) {
    return false;
  }

  for (size_t i = 0u; i < p->num_specs; i++) {
    if (pso_spec_entry_matches(p, &p->specs[i], tx, ty, tz, cur_fmts, use_tg_spec, eff_tg_bytes)) {
      if (p->specs[i].state == VK_PIPE_STATE_READY) {
        p->specs[i].last_used = ++p->spec_use_clock;
        p->last_spec_idx = i;
        return true;
      }
      if (p->specs[i].state == VK_PIPE_STATE_PENDING) {
        if (out_pending) *out_pending = true;
        return true;
      }
      return false;
    }
  }

  vk_async_compiler_t *ac = &w->async_compiler;
  if (!ac->initialized || !ac->enabled || p->internal_id == 0ULL) return false;

  /* Allocate and populate job before mutating p->specs so enqueue cannot fail mid-flight. */
  vk_async_compile_job_t *job = calloc(1, sizeof(*job));
  if (!job) return false;
  job->kind = VK_ASYNC_JOB_COMPUTE;
  job->pso_internal_id = p->internal_id;
  if (!fill_pso_compile_desc(p, tx, ty, tz, cur_fmts, use_tg_spec, needs_tg_growth, eff_tg_bytes,
                             true, &job->comp_desc)) {
    free(job);
    return false;
  }

  if (!pso_push_spec_lru_ex(w, p, tx, ty, tz, p->needs_storage_fmt_spec ? cur_fmts : NULL,
                            use_tg_spec, use_tg_spec ? eff_tg_bytes : NULL, VK_NULL_HANDLE,
                            VK_PIPE_STATE_PENDING, VK_NULL_HANDLE, w->max_pso_specs, NULL)) {
    free(job->comp_desc.consts);
    free(job->comp_desc.spirv_copy);
    free(job);
    return false;
  }

  p->async_compile_refs++;
  pthread_mutex_lock(&ac->mu);
  if (ac->pending_tail) {
    ac->pending_tail->next = job;
  } else {
    ac->pending_head = job;
  }
  ac->pending_tail = job;
  __atomic_store_n(&ac->in_flight_count, ac->in_flight_count + 1u, __ATOMIC_RELEASE);
  pthread_cond_signal(&ac->cv_work);
  pthread_mutex_unlock(&ac->mu);

  if (out_pending) *out_pending = true;
  return true;
}

VkPipeline get_or_create_vk_pipeline(worker_t *w,
                                            vk_cmd_slot_t *slot,
                                            vk_pipeline_t *p,
                                            uint32_t tx,
                                            uint32_t ty,
                                            uint32_t tz,
                                            const ptrdiff_t *comp_tex_idx,
                                            const uint32_t *comp_tg_bytes) {
  if (!p->needs_storage_fmt_spec && !p->has_tg_spec && p->last_spec_idx < p->num_specs) {
    vk_pso_spec_t *ls = &p->specs[p->last_spec_idx];
    if (ls->tx == tx && ls->ty == ty && ls->tz == tz && !ls->has_tg_spec &&
        ls->state == VK_PIPE_STATE_READY) {
      ls->last_used = ++p->spec_use_clock;
      return ls->pipeline;
    }
  }

  (void)async_compiler_reap(w);

  VkFormat cur_fmts[KMTL_VK_MAX_GFX_TEXTURES];
  uint32_t eff_tg_bytes[KMTL_MAX_TG_MEM_SLOTS];
  bool use_tg_spec = false;
  bool needs_tg_growth = false;
  if (!pso_resolve_spec_key(w, p, comp_tex_idx, comp_tg_bytes, cur_fmts, eff_tg_bytes,
                            &use_tg_spec, &needs_tg_growth)) {
    return VK_NULL_HANDLE;
  }

  for (;;) {
    bool found_pending = false;
    if (p->last_spec_idx < p->num_specs) {
      vk_pso_spec_t *ls = &p->specs[p->last_spec_idx];
      if (pso_spec_entry_matches(p, ls, tx, ty, tz, cur_fmts, use_tg_spec, eff_tg_bytes)) {
        if (ls->state == VK_PIPE_STATE_READY) {
          ls->last_used = ++p->spec_use_clock;
          if (use_tg_spec) w->stats.compute_tg_spec_hits++;
          return ls->pipeline;
        }
        if (ls->state == VK_PIPE_STATE_FAILED) return VK_NULL_HANDLE;
        found_pending = true;
      }
    }
    if (!found_pending) {
      for (size_t i = 0u; i < p->num_specs; i++) {
        if (i == p->last_spec_idx) continue;
        if (pso_spec_entry_matches(p, &p->specs[i], tx, ty, tz, cur_fmts, use_tg_spec,
                                   eff_tg_bytes)) {
          if (p->specs[i].state == VK_PIPE_STATE_READY) {
            p->specs[i].last_used = ++p->spec_use_clock;
            p->last_spec_idx = i;
            if (use_tg_spec) w->stats.compute_tg_spec_hits++;
            return p->specs[i].pipeline;
          }
          if (p->specs[i].state == VK_PIPE_STATE_FAILED) return VK_NULL_HANDLE;
          found_pending = true;
          break;
        }
      }
    }
    if (!found_pending) break;
    uint64_t pso_id = p->internal_id;
    if (!async_compiler_wait_one(w, false, 0ULL, NULL)) return VK_NULL_HANDLE;
    p = find_pso_by_internal_id(w, pso_id);
    if (!p) return VK_NULL_HANDLE;
  }

  vk_pso_compile_desc_t desc;
  if (!fill_pso_compile_desc(p, tx, ty, tz, cur_fmts, use_tg_spec, needs_tg_growth, eff_tg_bytes,
                             false, &desc)) {
    return VK_NULL_HANDLE;
  }
  const uint32_t *spv_words = (p->fn_spec && p->fn_spec->spirv) ? p->fn_spec->spirv : NULL;
  size_t spv_bytes = (p->fn_spec && p->fn_spec->spirv) ? p->fn_spec->spirv_bytes : 0u;
  VkShaderModule owned_spec_shader = VK_NULL_HANDLE;
  bool tg_fallback = false;
  VkPipeline pipe = create_vk_compute_pipeline_from_desc(w, &desc, spv_words, spv_bytes,
                                                         &owned_spec_shader, &tg_fallback);
  if (pipe == VK_NULL_HANDLE) return VK_NULL_HANDLE;
  kido_vk_cache_mark_dirty(&w->pipe_cache, monotonic_ns());

  bool stored_tg_spec = use_tg_spec && !tg_fallback;
  if (!pso_push_spec_lru_ex(w, p, tx, ty, tz, p->needs_storage_fmt_spec ? cur_fmts : NULL,
                            stored_tg_spec, stored_tg_spec ? eff_tg_bytes : NULL,
                            owned_spec_shader, VK_PIPE_STATE_READY, pipe, w->max_pso_specs, slot)) {
    vkDestroyPipeline(w->device, pipe, NULL);
    if (owned_spec_shader) vkDestroyShaderModule(w->device, owned_spec_shader, NULL);
    return VK_NULL_HANDLE;
  }
  if (stored_tg_spec) w->stats.compute_tg_spec_misses++;
  return pipe;
}

bool build_fn_spec_info(const vk_func_const_t *consts,
                               uint32_t num_consts,
                               VkSpecializationMapEntry **out_entries,
                               uint8_t **out_data,
                               VkSpecializationInfo *out_info) {
  *out_entries = NULL;
  *out_data = NULL;
  memset(out_info, 0, sizeof(*out_info));
  if (num_consts == 0 || !consts) return true;

  VkSpecializationMapEntry *entries = calloc(num_consts, sizeof(*entries));
  uint8_t *sdata = calloc(1, (size_t)num_consts * 64u);
  if (!entries || !sdata) {
    free(entries);
    free(sdata);
    return false;
  }
  uint32_t off = 0;
  for (uint32_t i = 0; i < num_consts; i++) {
    entries[i].constantID = consts[i].index;
    entries[i].offset = off;
    if (consts[i].data_type == 53u) {
      VkBool32 bv = consts[i].value[0] ? VK_TRUE : VK_FALSE;
      entries[i].size = 4;
      memcpy(sdata + off, &bv, 4);
      off += 4;
    } else {
      entries[i].size = consts[i].value_len;
      memcpy(sdata + off, consts[i].value, consts[i].value_len);
      off += consts[i].value_len;
    }
  }
  out_info->mapEntryCount = num_consts;
  out_info->pMapEntries = entries;
  out_info->dataSize = off;
  out_info->pData = sdata;
  *out_entries = entries;
  *out_data = sdata;
  return true;
}

static bool build_frag_spec_info_with_header(const vk_rpso_compile_desc_t *d,
                                             VkSpecializationMapEntry **out_entries,
                                             uint8_t **out_data,
                                             VkSpecializationInfo *out_info) {
  *out_entries = NULL;
  *out_data = NULL;
  memset(out_info, 0, sizeof(*out_info));
  uint32_t n_fn = d->frag_num_consts;
  uint32_t n_hdr = d->is_header_spec ? d->header_spec_count : 0u;
  uint32_t total = n_fn + n_hdr;
  if (total == 0u) return true;

  VkSpecializationMapEntry *entries = calloc(total, sizeof(*entries));
  size_t data_cap = (size_t)n_fn * 64u + (size_t)n_hdr * 4u;
  uint8_t *sdata = calloc(1, data_cap ? data_cap : 4u);
  if (!entries || !sdata) {
    free(entries);
    free(sdata);
    return false;
  }
  uint32_t off = 0u;
  for (uint32_t i = 0u; i < n_fn; i++) {
    entries[i].constantID = d->frag_consts[i].index;
    entries[i].offset = off;
    if (d->frag_consts[i].data_type == 53u) {
      VkBool32 bv = d->frag_consts[i].value[0] ? VK_TRUE : VK_FALSE;
      entries[i].size = 4u;
      memcpy(sdata + off, &bv, 4u);
      off += 4u;
    } else {
      entries[i].size = d->frag_consts[i].value_len;
      memcpy(sdata + off, d->frag_consts[i].value, d->frag_consts[i].value_len);
      off += d->frag_consts[i].value_len;
    }
  }
  for (uint32_t i = 0u; i < n_hdr; i++) {
    entries[n_fn + i].constantID = d->header_spec_ids[i];
    entries[n_fn + i].offset = off;
    entries[n_fn + i].size = 4u;
    memcpy(sdata + off, &d->header_spec_vals[i], 4u);
    off += 4u;
  }
  out_info->mapEntryCount = total;
  out_info->pMapEntries = entries;
  out_info->dataSize = off;
  out_info->pData = sdata;
  *out_entries = entries;
  *out_data = sdata;
  return true;
}

static VkPipeline create_vk_render_pipeline_from_desc(const worker_t *w,
                                                      const vk_rpso_compile_desc_t *d) {
  VkSpecializationMapEntry *v_entries = NULL, *f_entries = NULL;
  uint8_t *v_data = NULL, *f_data = NULL;
  VkSpecializationInfo v_sinfo = {0}, f_sinfo = {0};
  if (!build_fn_spec_info(d->vtx_consts, d->vtx_num_consts, &v_entries, &v_data, &v_sinfo) ||
      !build_frag_spec_info_with_header(d, &f_entries, &f_data, &f_sinfo)) {
    free(v_entries); free(v_data); free(f_entries); free(f_data);
    return VK_NULL_HANDLE;
  }

  VkPipelineShaderStageCreateInfo stages[2];
  uint32_t n_stages = 0;
  stages[n_stages++] = (VkPipelineShaderStageCreateInfo){
      .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
      .stage = VK_SHADER_STAGE_VERTEX_BIT,
      .module = d->vtx_shader,
      .pName = d->vtx_entry[0] ? d->vtx_entry : "main",
      .pSpecializationInfo = (d->vtx_num_consts > 0) ? &v_sinfo : NULL,
  };
  if (d->has_frag && d->frag_shader != VK_NULL_HANDLE) {
    stages[n_stages++] = (VkPipelineShaderStageCreateInfo){
        .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
        .stage = VK_SHADER_STAGE_FRAGMENT_BIT,
        .module = d->frag_shader,
        .pName = d->frag_entry[0] ? d->frag_entry : "main",
        .pSpecializationInfo = (f_sinfo.mapEntryCount > 0u) ? &f_sinfo : NULL,
    };
  }

  if (!kido_vk_validate_vertex_desc_limits(d->vtx_attrs, d->num_vtx_attrs,
                                             d->vtx_layouts, d->num_vtx_layouts,
                                             &w->props.limits, NULL)) {
    free(v_entries); free(v_data); free(f_entries); free(f_data);
    return VK_NULL_HANDLE;
  }
  VkVertexInputBindingDescription vbindings[KMTL_MAX_VERTEX_LAYOUTS];
  for (uint32_t i = 0; i < d->num_vtx_layouts; i++) {
    const struct kmtl_vertex_layout_desc *vl = &d->vtx_layouts[i];
    if (vl->layout_index >= KMTL_MAX_VERTEX_LAYOUTS || vl->layout_index >= KMTL_MAX_BUFFER_SLOTS ||
        vl->step_function > 2u) {
      free(v_entries); free(v_data); free(f_entries); free(f_data);
      return VK_NULL_HANDLE;
    }
    bool is_const = (vl->step_function == 0u);
    bool is_inst = (vl->step_function == 2u || is_const);
    uint32_t stride = (vl->stride == KMTL_VERTEX_STRIDE_DYNAMIC || is_const) ? 0u : vl->stride;
    vbindings[i] = (VkVertexInputBindingDescription){
        .binding = vl->layout_index,
        .stride = stride,
        .inputRate = is_inst ? VK_VERTEX_INPUT_RATE_INSTANCE : VK_VERTEX_INPUT_RATE_VERTEX,
    };
  }

  VkVertexInputAttributeDescription vattrs[KMTL_MAX_VERTEX_ATTRS];
  for (uint32_t i = 0; i < d->num_vtx_attrs; i++) {
    VkFormat vf = VK_FORMAT_UNDEFINED;
    if (d->vtx_attrs[i].attr_index >= KMTL_MAX_VERTEX_ATTRS ||
        d->vtx_attrs[i].buffer_index >= KMTL_MAX_BUFFER_SLOTS ||
        !kido_vk_map_vertex_format(d->vtx_attrs[i].format, &vf)) {
      free(v_entries); free(v_data); free(f_entries); free(f_data);
      return VK_NULL_HANDLE;
    }
    vattrs[i] = (VkVertexInputAttributeDescription){
        .location = d->vtx_attrs[i].attr_index,
        .binding = d->vtx_attrs[i].buffer_index,
        .format = vf,
        .offset = d->vtx_attrs[i].offset,
    };
  }

  VkPipelineVertexInputStateCreateInfo vi = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO,
      .vertexBindingDescriptionCount = d->num_vtx_layouts,
      .pVertexBindingDescriptions = d->num_vtx_layouts ? vbindings : NULL,
      .vertexAttributeDescriptionCount = d->num_vtx_attrs,
      .pVertexAttributeDescriptions = d->num_vtx_attrs ? vattrs : NULL,
  };

  VkPrimitiveTopology base_topo = (d->topo_class == 0u)   ? VK_PRIMITIVE_TOPOLOGY_POINT_LIST
                                  : (d->topo_class == 1u) ? VK_PRIMITIVE_TOPOLOGY_LINE_LIST
                                                          : VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;
  VkPipelineInputAssemblyStateCreateInfo ia = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO,
      .topology = base_topo,
      .primitiveRestartEnable = VK_FALSE,
  };

  /* Dynamic viewport & scissor with count require viewportCount = 0 and scissorCount = 0. */
  VkPipelineViewportStateCreateInfo vp = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO,
      .viewportCount = 0,
      .pViewports = NULL,
      .scissorCount = 0,
      .pScissors = NULL,
  };

  VkPolygonMode poly_mode = (d->fill_mode == 1u && w->has_fill_mode_non_solid)
                                ? VK_POLYGON_MODE_LINE
                                : VK_POLYGON_MODE_FILL;
  VkPipelineRasterizationStateCreateInfo rs = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO,
      .depthClampEnable = (d->depth_clamp != 0u && w->has_depth_clamp) ? VK_TRUE : VK_FALSE,
      .rasterizerDiscardEnable = d->raster_enabled ? VK_FALSE : VK_TRUE,
      .polygonMode = poly_mode,
      .cullMode = VK_CULL_MODE_NONE,
      .frontFace = VK_FRONT_FACE_CLOCKWISE,
      .depthBiasEnable = VK_FALSE,
      .lineWidth = 1.0f,
  };

  VkSampleCountFlagBits sc = VK_SAMPLE_COUNT_1_BIT;
  (void)kido_vk_map_sample_count(d->sample_count ? d->sample_count : 1u, &sc);
  VkPipelineMultisampleStateCreateInfo ms = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO,
      .rasterizationSamples = sc,
      .sampleShadingEnable = VK_FALSE,
      .alphaToCoverageEnable = d->alpha_to_coverage ? VK_TRUE : VK_FALSE,
      .alphaToOneEnable = d->alpha_to_one ? VK_TRUE : VK_FALSE,
  };

  VkPipelineDepthStencilStateCreateInfo ds = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO,
      .depthTestEnable = VK_FALSE,
      .depthWriteEnable = VK_FALSE,
      .depthCompareOp = VK_COMPARE_OP_ALWAYS,
      .depthBoundsTestEnable = VK_FALSE,
      .stencilTestEnable = VK_FALSE,
  };

  VkPipelineColorBlendStateCreateInfo cb = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO,
      .flags = (d->has_frag && d->frag_has_input_att && w->has_raster_order_color_access)
                   ? VK_PIPELINE_COLOR_BLEND_STATE_CREATE_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_BIT_EXT
                   : 0u,
      .logicOpEnable = VK_FALSE,
      .attachmentCount = d->color_count,
      .pAttachments = d->color_count ? d->color_blends : NULL,
  };

  static const VkDynamicState kDynStates[] = {
      VK_DYNAMIC_STATE_VIEWPORT_WITH_COUNT,
      VK_DYNAMIC_STATE_SCISSOR_WITH_COUNT,
      VK_DYNAMIC_STATE_CULL_MODE,
      VK_DYNAMIC_STATE_FRONT_FACE,
      VK_DYNAMIC_STATE_PRIMITIVE_TOPOLOGY,
      VK_DYNAMIC_STATE_DEPTH_TEST_ENABLE,
      VK_DYNAMIC_STATE_DEPTH_WRITE_ENABLE,
      VK_DYNAMIC_STATE_DEPTH_COMPARE_OP,
      VK_DYNAMIC_STATE_STENCIL_TEST_ENABLE,
      VK_DYNAMIC_STATE_STENCIL_OP,
      VK_DYNAMIC_STATE_STENCIL_COMPARE_MASK,
      VK_DYNAMIC_STATE_STENCIL_WRITE_MASK,
      VK_DYNAMIC_STATE_STENCIL_REFERENCE,
      VK_DYNAMIC_STATE_DEPTH_BIAS,
      VK_DYNAMIC_STATE_DEPTH_BIAS_ENABLE,
      VK_DYNAMIC_STATE_BLEND_CONSTANTS,
      VK_DYNAMIC_STATE_PRIMITIVE_RESTART_ENABLE,
  };
  uint32_t dyn_count = (uint32_t)(sizeof(kDynStates) / sizeof(kDynStates[0]));
  if (!w->pfn_cmd_set_primitive_restart_enable) dyn_count--;
  VkPipelineDynamicStateCreateInfo dyn = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO,
      .dynamicStateCount = dyn_count,
      .pDynamicStates = kDynStates,
  };

  VkPipelineRenderingCreateInfo rend = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_RENDERING_CREATE_INFO,
      .colorAttachmentCount = d->color_count,
      .pColorAttachmentFormats = d->color_count ? d->color_formats : NULL,
      .depthAttachmentFormat = d->depth_format,
      .stencilAttachmentFormat = d->stencil_format,
  };

  VkGraphicsPipelineCreateInfo gpci = {
      .sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO,
      .pNext = (d->legacy_rp != VK_NULL_HANDLE) ? NULL : &rend,
      .flags = (d->has_frag && d->frag_has_input_att && w->has_att_feedback_loop)
                   ? VK_PIPELINE_CREATE_COLOR_ATTACHMENT_FEEDBACK_LOOP_BIT_EXT
                   : 0u,
      .stageCount = n_stages,
      .pStages = stages,
      .pVertexInputState = &vi,
      .pInputAssemblyState = &ia,
      .pViewportState = &vp,
      .pRasterizationState = &rs,
      .pMultisampleState = &ms,
      .pDepthStencilState = &ds,
      .pColorBlendState = &cb,
      .pDynamicState = &dyn,
      .layout = d->pipe_layout,
      .renderPass = d->legacy_rp,
      .subpass = 0,
  };

  VkPipeline pipe = VK_NULL_HANDLE;
  VkResult vr = vkCreateGraphicsPipelines(w->device, kido_vk_cache_handle(&w->pipe_cache), 1, &gpci,
                                          NULL, &pipe);
  free(v_entries);
  free(v_data);
  free(f_entries);
  free(f_data);
  if (vr != VK_SUCCESS) return VK_NULL_HANDLE;
  return pipe;
}

static bool fill_rpso_compile_desc(const vk_render_pipeline_t *rp,
                                   uint32_t topo_class,
                                   uint32_t fill_mode,
                                   uint32_t depth_clamp,
                                   bool uses_legacy_rp,
                                   VkRenderPass legacy_rp,
                                   bool copy_consts,
                                   vk_rpso_compile_desc_t *out) {
  memset(out, 0, sizeof(*out));
  out->vtx_shader = rp->vtx_shader;
  out->frag_shader = rp->frag_shader;
  memcpy(out->vtx_entry, rp->vtx_entry, sizeof(out->vtx_entry));
  memcpy(out->frag_entry, rp->frag_entry, sizeof(out->frag_entry));
  out->vtx_num_consts = rp->vtx_num_consts;
  out->frag_num_consts = rp->frag_num_consts;
  if (copy_consts) {
    if (rp->vtx_num_consts > 0u && rp->vtx_consts) {
      out->vtx_consts = malloc(rp->vtx_num_consts * sizeof(*out->vtx_consts));
      if (!out->vtx_consts) return false;
      memcpy(out->vtx_consts, rp->vtx_consts, rp->vtx_num_consts * sizeof(*out->vtx_consts));
    }
    if (rp->frag_num_consts > 0u && rp->frag_consts) {
      out->frag_consts = malloc(rp->frag_num_consts * sizeof(*out->frag_consts));
      if (!out->frag_consts) {
        free(out->vtx_consts);
        out->vtx_consts = NULL;
        return false;
      }
      memcpy(out->frag_consts, rp->frag_consts, rp->frag_num_consts * sizeof(*out->frag_consts));
    }
  } else {
    out->vtx_consts = rp->vtx_consts;
    out->frag_consts = rp->frag_consts;
  }
  out->has_frag = rp->has_frag;
  out->frag_has_input_att = (rp->has_frag && rp->frag_spv.input_att_mask != 0u);
  out->pipe_layout = rp->pipe_layout;
  out->legacy_rp = legacy_rp;
  out->sample_count = rp->sample_count;
  out->color_count = rp->color_count;
  memcpy(out->color_formats, rp->color_formats, sizeof(out->color_formats));
  memcpy(out->color_blends, rp->color_blends, sizeof(out->color_blends));
  out->depth_format = rp->depth_format;
  out->stencil_format = rp->stencil_format;
  out->alpha_to_coverage = rp->alpha_to_coverage;
  out->alpha_to_one = rp->alpha_to_one;
  out->raster_enabled = rp->raster_enabled;
  out->num_vtx_attrs = rp->num_vtx_attrs;
  memcpy(out->vtx_attrs, rp->vtx_attrs, sizeof(out->vtx_attrs));
  out->num_vtx_layouts = rp->num_vtx_layouts;
  memcpy(out->vtx_layouts, rp->vtx_layouts, sizeof(out->vtx_layouts));
  out->topo_class = topo_class;
  out->fill_mode = fill_mode;
  out->depth_clamp = depth_clamp;
  out->uses_legacy_rp = uses_legacy_rp;
  return true;
}

static void free_async_compile_job(vk_async_compile_job_t *job) {
  if (!job) return;
  free(job->desc.vtx_consts);
  free(job->desc.frag_consts);
  free(job->comp_desc.consts);
  free(job->comp_desc.spirv_copy);
  free(job);
}

static void *async_compiler_thread_main(void *arg) {
  worker_t *w = (worker_t *)arg;
  vk_async_compiler_t *ac = &w->async_compiler;
  for (;;) {
    pthread_mutex_lock(&ac->mu);
    while (!ac->stop && !ac->pending_head) {
      pthread_cond_wait(&ac->cv_work, &ac->mu);
    }
    if (ac->stop && !ac->pending_head) {
      pthread_mutex_unlock(&ac->mu);
      break;
    }
    vk_async_compile_job_t *job = ac->pending_head;
    ac->pending_head = job->next;
    if (!ac->pending_head) ac->pending_tail = NULL;
    job->next = NULL;
    pthread_mutex_unlock(&ac->mu);

    if (job->kind == VK_ASYNC_JOB_COMPUTE) {
      VkShaderModule spec_shader = VK_NULL_HANDLE;
      VkPipeline pipe = create_vk_compute_pipeline_from_desc(
          w, &job->comp_desc, job->comp_desc.spirv_copy, job->comp_desc.spirv_bytes,
          &spec_shader, NULL);
      job->result_pipe = pipe;
      job->result_spec_shader = spec_shader;
      job->result_ok = (pipe != VK_NULL_HANDLE);
    } else {
      VkPipeline pipe = create_vk_render_pipeline_from_desc(w, &job->desc);
      job->result_pipe = pipe;
      job->result_ok = (pipe != VK_NULL_HANDLE);
    }

    pthread_mutex_lock(&ac->mu);
    if (ac->done_tail) {
      ac->done_tail->next = job;
    } else {
      ac->done_head = job;
    }
    ac->done_tail = job;
    pthread_cond_broadcast(&ac->cv_done);
    int nfd = ac->notify_fd;
    pthread_mutex_unlock(&ac->mu);

    if (nfd >= 0) {
      uint64_t one = 1ULL;
      ssize_t wr = write(nfd, &one, sizeof(one));
      (void)wr;
    }
  }
  return NULL;
}

bool async_compiler_init(worker_t *w) {
  vk_async_compiler_t *ac = &w->async_compiler;
  memset(ac, 0, sizeof(*ac));
  ac->notify_fd = -1;
  const char *env = getenv("KIDO_VK_ASYNC_COMPILE");
  if (env && strcmp(env, "0") == 0) {
    ac->enabled = false;
    return true;
  }
  int efd = eventfd(0u, EFD_NONBLOCK | EFD_CLOEXEC);
  if (efd < 0) {
    ac->enabled = false;
    return true;
  }
  if (pthread_mutex_init(&ac->mu, NULL) != 0) {
    close(efd);
    return false;
  }
  if (pthread_cond_init(&ac->cv_work, NULL) != 0) {
    pthread_mutex_destroy(&ac->mu);
    close(efd);
    return false;
  }
  if (pthread_cond_init(&ac->cv_done, NULL) != 0) {
    pthread_cond_destroy(&ac->cv_work);
    pthread_mutex_destroy(&ac->mu);
    close(efd);
    return false;
  }
  ac->notify_fd = efd;
  if (pthread_create(&ac->thread, NULL, async_compiler_thread_main, w) != 0) {
    pthread_cond_destroy(&ac->cv_done);
    pthread_cond_destroy(&ac->cv_work);
    pthread_mutex_destroy(&ac->mu);
    close(efd);
    ac->notify_fd = -1;
    return false;
  }
  ac->initialized = true;
  ac->enabled = true;
  return true;
}

bool async_compiler_has_pending(worker_t *w) {
  vk_async_compiler_t *ac = &w->async_compiler;
  if (!ac->initialized) return false;
  return __atomic_load_n(&ac->in_flight_count, __ATOMIC_ACQUIRE) > 0u;
}

static vk_render_pipeline_t *find_rpso_by_internal_id(worker_t *w, uint64_t internal_id) {
  if (internal_id == 0ULL) return NULL;
  for (size_t i = 0; i < w->render_pipelines_cap; i++) {
    if (w->render_pipelines[i].active && w->render_pipelines[i].internal_id == internal_id) {
      return &w->render_pipelines[i];
    }
  }
  return NULL;
}

bool async_compiler_reap(worker_t *w) {
  vk_async_compiler_t *ac = &w->async_compiler;
  if (!ac->initialized) return false;
  if (__atomic_load_n(&ac->in_flight_count, __ATOMIC_ACQUIRE) == 0u) return false;
  if (ac->notify_fd >= 0) {
    uint64_t val = 0ULL;
    while (read(ac->notify_fd, &val, sizeof(val)) > 0) {}
  }
  pthread_mutex_lock(&ac->mu);
  vk_async_compile_job_t *list = ac->done_head;
  ac->done_head = NULL;
  ac->done_tail = NULL;
  uint32_t reaped = 0u;
  for (vk_async_compile_job_t *it = list; it; it = it->next) reaped++;
  uint32_t next_inflight = (ac->in_flight_count >= reaped) ? (ac->in_flight_count - reaped) : 0u;
  __atomic_store_n(&ac->in_flight_count, next_inflight, __ATOMIC_RELEASE);
  pthread_mutex_unlock(&ac->mu);

  bool any = (list != NULL);
  while (list) {
    vk_async_compile_job_t *job = list;
    list = job->next;
    if (job->kind == VK_ASYNC_JOB_COMPUTE) {
      vk_pipeline_t *p = find_pso_by_internal_id(w, job->pso_internal_id);
      if (!p) {
        if (job->result_pipe != VK_NULL_HANDLE) {
          vkDestroyPipeline(w->device, job->result_pipe, NULL);
        }
        if (job->result_spec_shader != VK_NULL_HANDLE) {
          vkDestroyShaderModule(w->device, job->result_spec_shader, NULL);
        }
        free_async_compile_job(job);
        continue;
      }
      if (p->async_compile_refs > 0u) p->async_compile_refs--;
      if (p->pending_destroy && p->inflight_refs == 0u) {
        if (job->result_pipe != VK_NULL_HANDLE) {
          vkDestroyPipeline(w->device, job->result_pipe, NULL);
        }
        if (job->result_spec_shader != VK_NULL_HANDLE) {
          vkDestroyShaderModule(w->device, job->result_spec_shader, NULL);
        }
        if (p->async_compile_refs == 0u) {
          destroy_pipeline_slot_now(w, p);
        }
        free_async_compile_job(job);
        continue;
      }
      if (job->result_ok && job->result_pipe != VK_NULL_HANDLE) {
        kido_vk_cache_mark_dirty(&w->pipe_cache, monotonic_ns());
      }
      bool updated = false;
      for (size_t vi = 0u; vi < p->num_specs; vi++) {
        vk_pso_spec_t *v = &p->specs[vi];
        if (pso_spec_entry_matches(p, v, job->comp_desc.tx, job->comp_desc.ty, job->comp_desc.tz,
                                   job->comp_desc.storage_fmts, job->comp_desc.use_tg_spec,
                                   job->comp_desc.tg_mem_bytes)) {
          if (job->result_ok && job->result_pipe != VK_NULL_HANDLE) {
            if (v->pipeline != VK_NULL_HANDLE) {
              vkDestroyPipeline(w->device, v->pipeline, NULL);
            }
            if (v->spec_shader != VK_NULL_HANDLE) {
              vkDestroyShaderModule(w->device, v->spec_shader, NULL);
            }
            v->pipeline = job->result_pipe;
            v->spec_shader = job->result_spec_shader;
            v->state = VK_PIPE_STATE_READY;
            v->last_used = ++p->spec_use_clock;
            p->last_spec_idx = vi;
            job->result_pipe = VK_NULL_HANDLE;
            job->result_spec_shader = VK_NULL_HANDLE;
            if (v->has_tg_spec) w->stats.compute_tg_spec_misses++;
          } else {
            v->state = VK_PIPE_STATE_FAILED;
          }
          updated = true;
          break;
        }
      }
      if (!updated && job->result_pipe != VK_NULL_HANDLE) {
        vkDestroyPipeline(w->device, job->result_pipe, NULL);
      }
      if (job->result_spec_shader != VK_NULL_HANDLE) {
        vkDestroyShaderModule(w->device, job->result_spec_shader, NULL);
      }
      free_async_compile_job(job);
      continue;
    }

    vk_render_pipeline_t *rp = find_rpso_by_internal_id(w, job->rpso_internal_id);
    if (!rp) {
      if (job->result_pipe != VK_NULL_HANDLE) {
        vkDestroyPipeline(w->device, job->result_pipe, NULL);
      }
      free_async_compile_job(job);
      continue;
    }
    if (rp->async_compile_refs > 0u) rp->async_compile_refs--;
    if (rp->pending_destroy && rp->inflight_refs == 0u) {
      if (job->result_pipe != VK_NULL_HANDLE) {
        vkDestroyPipeline(w->device, job->result_pipe, NULL);
      }
      if (rp->async_compile_refs == 0u) {
        destroy_render_pipeline_slot_now(w, rp);
      }
      free_async_compile_job(job);
      continue;
    }
    if (job->result_ok && job->result_pipe != VK_NULL_HANDLE) {
      kido_vk_cache_mark_dirty(&w->pipe_cache, monotonic_ns());
    }
    bool updated = false;
    uint32_t hcount = rp->has_header_spec ? rp->header_spec.num_entries : 0u;
    for (size_t vi = 0; vi < rp->num_variants; vi++) {
      vk_rpso_variant_t *v = &rp->variants[vi];
      if (v->topo_class == job->desc.topo_class &&
          v->fill_mode == job->desc.fill_mode &&
          v->depth_clamp == job->desc.depth_clamp &&
          v->uses_legacy_rp == job->desc.uses_legacy_rp &&
          v->is_header_spec == job->desc.is_header_spec &&
          (!v->is_header_spec ||
           memcmp(v->spec_vals, job->desc.header_spec_vals, hcount * sizeof(uint32_t)) == 0)) {
        if (job->result_ok && job->result_pipe != VK_NULL_HANDLE) {
          if (v->pipeline != VK_NULL_HANDLE) {
            vkDestroyPipeline(w->device, v->pipeline, NULL);
          }
          v->pipeline = job->result_pipe;
          v->state = VK_PIPE_STATE_READY;
          job->result_pipe = VK_NULL_HANDLE;
        } else {
          v->state = VK_PIPE_STATE_FAILED;
        }
        updated = true;
        break;
      }
    }
    if (!updated && job->result_pipe != VK_NULL_HANDLE) {
      vkDestroyPipeline(w->device, job->result_pipe, NULL);
    }
    if (job->is_init_variant) {
      rp->init_state = (job->result_ok && updated) ? VK_PIPE_STATE_READY : VK_PIPE_STATE_FAILED;
    }
    free_async_compile_job(job);
  }
  return any;
}

bool async_compiler_wait_one(worker_t *w, bool has_deadline, uint64_t deadline_ns, bool *out_timed_out) {
  if (out_timed_out) *out_timed_out = false;
  vk_async_compiler_t *ac = &w->async_compiler;
  if (!ac->initialized) return false;
  if (async_compiler_reap(w)) return true;

  pthread_mutex_lock(&ac->mu);
  while (!ac->done_head && ac->in_flight_count > 0u) {
    if (has_deadline) {
      uint64_t now = monotonic_ns();
      if (now >= deadline_ns) {
        pthread_mutex_unlock(&ac->mu);
        if (out_timed_out) *out_timed_out = true;
        return false;
      }
      struct timespec rel;
      uint64_t rem_ns = deadline_ns - now;
      if (rem_ns > 50000000ULL) rem_ns = 50000000ULL;
      struct timespec abs_ts;
      clock_gettime(CLOCK_REALTIME, &abs_ts);
      uint64_t add_ns = (uint64_t)abs_ts.tv_nsec + rem_ns;
      abs_ts.tv_sec += (time_t)(add_ns / 1000000000ULL);
      abs_ts.tv_nsec = (long)(add_ns % 1000000000ULL);
      (void)rel;
      int rc = pthread_cond_timedwait(&ac->cv_done, &ac->mu, &abs_ts);
      if (rc == ETIMEDOUT && monotonic_ns() >= deadline_ns && !ac->done_head) {
        pthread_mutex_unlock(&ac->mu);
        if (out_timed_out) *out_timed_out = true;
        return false;
      }
    } else {
      pthread_cond_wait(&ac->cv_done, &ac->mu);
    }
  }
  bool has_done = (ac->done_head != NULL);
  pthread_mutex_unlock(&ac->mu);
  if (has_done) {
    (void)async_compiler_reap(w);
    return true;
  }
  return false;
}

bool async_compiler_drain(worker_t *w, uint64_t timeout_ms, bool *out_timed_out) {
  if (out_timed_out) *out_timed_out = false;
  vk_async_compiler_t *ac = &w->async_compiler;
  if (!ac->initialized) return true;
  bool has_deadline = (timeout_ms > 0ULL);
  uint64_t deadline_ns = 0ULL;
  if (has_deadline) {
    uint64_t now = monotonic_ns();
    uint64_t add = (timeout_ms > UINT64_MAX / 1000000ULL) ? UINT64_MAX : (timeout_ms * 1000000ULL);
    deadline_ns = (add > UINT64_MAX - now) ? UINT64_MAX : (now + add);
  }
  while (async_compiler_has_pending(w)) {
    bool timed_out = false;
    if (!async_compiler_wait_one(w, has_deadline, deadline_ns, &timed_out)) {
      if (timed_out) {
        if (out_timed_out) *out_timed_out = true;
        return false;
      }
    }
  }
  return true;
}

bool async_compiler_enqueue_rpso(worker_t *w,
                                 vk_render_pipeline_t *rp,
                                 uint32_t topo_class,
                                 uint32_t fill_mode,
                                 uint32_t depth_clamp,
                                 bool uses_legacy_rp,
                                 bool is_init_variant) {
  vk_async_compiler_t *ac = &w->async_compiler;
  if (!ac->initialized || !ac->enabled || !rp) return false;
  vk_async_compile_job_t *job = calloc(1, sizeof(*job));
  if (!job) return false;
  job->rpso_internal_id = rp->internal_id;
  job->is_init_variant = is_init_variant;
  VkRenderPass legacy_rp = uses_legacy_rp ? rp->compat_render_pass : VK_NULL_HANDLE;
  if (!fill_rpso_compile_desc(rp, topo_class, fill_mode, depth_clamp, uses_legacy_rp, legacy_rp,
                              true, &job->desc)) {
    free(job);
    return false;
  }
  rp->async_compile_refs++;
  pthread_mutex_lock(&ac->mu);
  if (ac->pending_tail) {
    ac->pending_tail->next = job;
  } else {
    ac->pending_head = job;
  }
  ac->pending_tail = job;
  __atomic_store_n(&ac->in_flight_count, ac->in_flight_count + 1u, __ATOMIC_RELEASE);
  pthread_cond_signal(&ac->cv_work);
  pthread_mutex_unlock(&ac->mu);
  return true;
}

void async_compiler_destroy(worker_t *w) {
  vk_async_compiler_t *ac = &w->async_compiler;
  if (!ac->initialized) {
    if (ac->notify_fd >= 0) {
      close(ac->notify_fd);
      ac->notify_fd = -1;
    }
    return;
  }
  pthread_mutex_lock(&ac->mu);
  ac->stop = true;
  pthread_cond_broadcast(&ac->cv_work);
  pthread_mutex_unlock(&ac->mu);
  pthread_join(ac->thread, NULL);
  (void)async_compiler_reap(w);
  pthread_cond_destroy(&ac->cv_done);
  pthread_cond_destroy(&ac->cv_work);
  pthread_mutex_destroy(&ac->mu);
  if (ac->notify_fd >= 0) {
    close(ac->notify_fd);
    ac->notify_fd = -1;
  }
  ac->initialized = false;
  ac->enabled = false;
}

VkPipeline create_vk_render_pipeline_variant(worker_t *w,
                                                    const vk_render_pipeline_t *rp,
                                                    uint32_t topo_class,
                                                    uint32_t fill_mode,
                                                    uint32_t depth_clamp,
                                                    VkRenderPass legacy_rp) {
  vk_rpso_compile_desc_t desc;
  if (!fill_rpso_compile_desc(rp, topo_class, fill_mode, depth_clamp,
                              legacy_rp != VK_NULL_HANDLE, legacy_rp, false, &desc)) {
    return VK_NULL_HANDLE;
  }
  VkPipeline pipe = create_vk_render_pipeline_from_desc(w, &desc);
  if (pipe == VK_NULL_HANDLE) return VK_NULL_HANDLE;
  kido_vk_cache_mark_dirty(&w->pipe_cache, monotonic_ns());
  return pipe;
}

VkPipeline get_or_create_render_variant(worker_t *w,
                                               vk_render_pipeline_t *rp,
                                               uint32_t topo_class,
                                               uint32_t fill_mode,
                                               uint32_t depth_clamp,
                                               bool uses_legacy_rp) {
  (void)async_compiler_reap(w);
  for (;;) {
    bool found_pending = false;
    for (size_t i = 0; i < rp->num_variants; i++) {
      if (!rp->variants[i].is_header_spec &&
          !rp->variants[i].has_storage_fmt_spec &&
          rp->variants[i].topo_class == topo_class &&
          rp->variants[i].fill_mode == fill_mode &&
          rp->variants[i].depth_clamp == depth_clamp &&
          rp->variants[i].uses_legacy_rp == uses_legacy_rp) {
        if (rp->variants[i].state == VK_PIPE_STATE_READY) {
          rp->variants[i].last_used = ++rp->variant_use_clock;
          return rp->variants[i].pipeline;
        }
        if (rp->variants[i].state == VK_PIPE_STATE_FAILED) {
          return VK_NULL_HANDLE;
        }
        found_pending = true;
        break;
      }
    }
    if (!found_pending) break;
    uint64_t rpso_id = rp->internal_id;
    if (!async_compiler_wait_one(w, false, 0ULL, NULL)) return VK_NULL_HANDLE;
    rp = find_rpso_by_internal_id(w, rpso_id);
    if (!rp) return VK_NULL_HANDLE;
  }
  VkRenderPass use_rp = VK_NULL_HANDLE;
  if (uses_legacy_rp) {
    if (rp->compat_render_pass == VK_NULL_HANDLE) {
      rp->compat_render_pass = create_fbfetch_render_pass(
          w, rp->color_count, rp->color_formats, NULL, NULL, rp->depth_format,
          VK_ATTACHMENT_LOAD_OP_LOAD, VK_ATTACHMENT_STORE_OP_STORE, rp->stencil_format,
          VK_ATTACHMENT_LOAD_OP_LOAD, VK_ATTACHMENT_STORE_OP_STORE, rp->sample_count);
      if (rp->compat_render_pass == VK_NULL_HANDLE) return VK_NULL_HANDLE;
    }
    use_rp = rp->compat_render_pass;
  }
  VkPipeline pipe =
      create_vk_render_pipeline_variant(w, rp, topo_class, fill_mode, depth_clamp, use_rp);
  if (pipe == VK_NULL_HANDLE) return VK_NULL_HANDLE;
  if (!rpso_push_variant(rp, topo_class, fill_mode, depth_clamp, uses_legacy_rp, pipe)) {
    vkDestroyPipeline(w->device, pipe, NULL);
    return VK_NULL_HANDLE;
  }
  return pipe;
}

static bool rpso_push_spec_variant_lru(worker_t *w,
                                       vk_cmd_slot_t *slot,
                                       vk_render_pipeline_t *rp,
                                       uint32_t topo_class,
                                       uint32_t fill_mode,
                                       uint32_t depth_clamp,
                                       bool uses_legacy_rp,
                                       const uint32_t spec_vals[KIDO_VK_SPEC_MAX_WORDS],
                                       vk_pipe_state_t state,
                                       VkPipeline pipe) {
  uint64_t stamp = ++rp->variant_use_clock;
  if (rp->num_variants >= KMTL_DEF_MAX_RPSO_SPEC_VARIANTS) {
    size_t lru = SIZE_MAX;
    for (size_t i = 0; i < rp->num_variants; i++) {
      if (!rp->variants[i].is_header_spec || rp->variants[i].state == VK_PIPE_STATE_PENDING) {
        continue;
      }
      if (lru == SIZE_MAX || rp->variants[i].last_used < rp->variants[lru].last_used) {
        lru = i;
      }
    }
    if (lru == SIZE_MAX) return false;
    VkPipeline old_pipe = rp->variants[lru].pipeline;
    if (old_pipe != VK_NULL_HANDLE) {
      if (slot) {
        if (!slot_push_deferred_pipe(slot, old_pipe)) return false;
      } else if (rp->inflight_refs == 0u) {
        vkDestroyPipeline(w->device, old_pipe, NULL);
      } else {
        return false;
      }
    }
    vk_rpso_variant_t *v = &rp->variants[lru];
    memset(v, 0, sizeof(*v));
    v->topo_class = topo_class;
    v->fill_mode = fill_mode;
    v->depth_clamp = depth_clamp;
    v->uses_legacy_rp = uses_legacy_rp;
    v->is_header_spec = true;
    memcpy(v->spec_vals, spec_vals, rp->header_spec.num_entries * sizeof(uint32_t));
    v->last_used = stamp;
    v->state = state;
    v->pipeline = pipe;
    return true;
  }
  if (rp->num_variants == rp->variants_cap) {
    size_t ncap = 0u;
    vk_rpso_variant_t *nv = (vk_rpso_variant_t *)safe_grow_array(
        rp->variants, rp->variants_cap, 16u, sizeof(*nv), &ncap, false);
    if (!nv) return false;
    rp->variants = nv;
    rp->variants_cap = ncap;
  }
  vk_rpso_variant_t *v = &rp->variants[rp->num_variants++];
  memset(v, 0, sizeof(*v));
  v->topo_class = topo_class;
  v->fill_mode = fill_mode;
  v->depth_clamp = depth_clamp;
  v->uses_legacy_rp = uses_legacy_rp;
  v->is_header_spec = true;
  memcpy(v->spec_vals, spec_vals, rp->header_spec.num_entries * sizeof(uint32_t));
  v->last_used = stamp;
  v->state = state;
  v->pipeline = pipe;
  return true;
}

static bool async_compiler_enqueue_rpso_spec(worker_t *w,
                                             vk_render_pipeline_t *rp,
                                             uint32_t topo_class,
                                             uint32_t fill_mode,
                                             uint32_t depth_clamp,
                                             bool uses_legacy_rp,
                                             const uint32_t spec_vals[KIDO_VK_SPEC_MAX_WORDS]) {
  vk_async_compiler_t *ac = &w->async_compiler;
  if (!ac->initialized || !ac->enabled || !rp || !rp->has_header_spec ||
      rp->spec_frag_shader == VK_NULL_HANDLE) {
    return false;
  }
  vk_async_compile_job_t *job = calloc(1, sizeof(*job));
  if (!job) return false;
  job->rpso_internal_id = rp->internal_id;
  job->is_init_variant = false;
  VkRenderPass legacy_rp = uses_legacy_rp ? rp->compat_render_pass : VK_NULL_HANDLE;
  if (!fill_rpso_compile_desc(rp, topo_class, fill_mode, depth_clamp, uses_legacy_rp, legacy_rp,
                              true, &job->desc)) {
    free(job);
    return false;
  }
  job->desc.frag_shader = rp->spec_frag_shader;
  job->desc.is_header_spec = true;
  job->desc.header_spec_count = rp->header_spec.num_entries;
  for (uint32_t e = 0u; e < rp->header_spec.num_entries; e++) {
    job->desc.header_spec_ids[e] = rp->header_spec.entries[e].spec_id;
    job->desc.header_spec_vals[e] = spec_vals[e];
  }
  rp->async_compile_refs++;
  pthread_mutex_lock(&ac->mu);
  if (ac->pending_tail) {
    ac->pending_tail->next = job;
  } else {
    ac->pending_head = job;
  }
  ac->pending_tail = job;
  __atomic_store_n(&ac->in_flight_count, ac->in_flight_count + 1u, __ATOMIC_RELEASE);
  pthread_cond_signal(&ac->cv_work);
  pthread_mutex_unlock(&ac->mu);
  return true;
}

bool rpso_ensure_header_spec_async(worker_t *w,
                                   vk_render_pipeline_t *rp,
                                   uint32_t topo_class,
                                   uint32_t fill_mode,
                                   uint32_t depth_clamp,
                                   bool uses_legacy_rp,
                                   const uint32_t spec_vals[KIDO_VK_SPEC_MAX_WORDS],
                                   bool *out_pending) {
  if (out_pending) *out_pending = false;
  if (!w || !rp || !rp->has_header_spec || rp->spec_frag_shader == VK_NULL_HANDLE) return false;
  uint32_t hcount = rp->header_spec.num_entries;
  for (size_t i = 0; i < rp->num_variants; i++) {
    vk_rpso_variant_t *v = &rp->variants[i];
    if (v->is_header_spec &&
        v->topo_class == topo_class &&
        v->fill_mode == fill_mode &&
        v->depth_clamp == depth_clamp &&
        v->uses_legacy_rp == uses_legacy_rp &&
        memcmp(v->spec_vals, spec_vals, hcount * sizeof(uint32_t)) == 0) {
      if (v->state == VK_PIPE_STATE_READY) {
        v->last_used = ++rp->variant_use_clock;
        return true;
      }
      if (v->state == VK_PIPE_STATE_PENDING) {
        if (out_pending) *out_pending = true;
        return true;
      }
      return false;
    }
  }
  if (!w->async_compiler.initialized || !w->async_compiler.enabled) return false;
  if (uses_legacy_rp && rp->compat_render_pass == VK_NULL_HANDLE) {
    rp->compat_render_pass = create_fbfetch_render_pass(
        w, rp->color_count, rp->color_formats, NULL, NULL, rp->depth_format,
        VK_ATTACHMENT_LOAD_OP_LOAD, VK_ATTACHMENT_STORE_OP_STORE, rp->stencil_format,
        VK_ATTACHMENT_LOAD_OP_LOAD, VK_ATTACHMENT_STORE_OP_STORE, rp->sample_count);
    if (rp->compat_render_pass == VK_NULL_HANDLE) return false;
  }
  if (!rpso_push_spec_variant_lru(w, NULL, rp, topo_class, fill_mode, depth_clamp, uses_legacy_rp,
                                  spec_vals, VK_PIPE_STATE_PENDING, VK_NULL_HANDLE)) {
    return false;
  }
  if (!async_compiler_enqueue_rpso_spec(w, rp, topo_class, fill_mode, depth_clamp, uses_legacy_rp,
                                        spec_vals)) {
    if (rp->num_variants > 0u) rp->num_variants--;
    return false;
  }
  if (out_pending) *out_pending = true;
  return true;
}

VkPipeline get_or_create_render_spec_variant(worker_t *w,
                                             vk_cmd_slot_t *slot,
                                             vk_render_pipeline_t *rp,
                                             uint32_t topo_class,
                                             uint32_t fill_mode,
                                             uint32_t depth_clamp,
                                             bool uses_legacy_rp,
                                             const uint32_t spec_vals[KIDO_VK_SPEC_MAX_WORDS]) {
  if (!w || !rp || !rp->has_header_spec || rp->spec_frag_shader == VK_NULL_HANDLE) {
    return VK_NULL_HANDLE;
  }
  (void)async_compiler_reap(w);
  uint32_t hcount = rp->header_spec.num_entries;
  for (;;) {
    bool found_pending = false;
    for (size_t i = 0; i < rp->num_variants; i++) {
      vk_rpso_variant_t *v = &rp->variants[i];
      if (v->is_header_spec &&
          v->topo_class == topo_class &&
          v->fill_mode == fill_mode &&
          v->depth_clamp == depth_clamp &&
          v->uses_legacy_rp == uses_legacy_rp &&
          memcmp(v->spec_vals, spec_vals, hcount * sizeof(uint32_t)) == 0) {
        if (v->state == VK_PIPE_STATE_READY) {
          v->last_used = ++rp->variant_use_clock;
          return v->pipeline;
        }
        if (v->state == VK_PIPE_STATE_FAILED) {
          return VK_NULL_HANDLE;
        }
        found_pending = true;
        break;
      }
    }
    if (!found_pending) break;
    uint64_t rpso_id = rp->internal_id;
    if (!async_compiler_wait_one(w, false, 0ULL, NULL)) return VK_NULL_HANDLE;
    rp = find_rpso_by_internal_id(w, rpso_id);
    if (!rp) return VK_NULL_HANDLE;
  }

  VkRenderPass use_rp = VK_NULL_HANDLE;
  if (uses_legacy_rp) {
    if (rp->compat_render_pass == VK_NULL_HANDLE) {
      rp->compat_render_pass = create_fbfetch_render_pass(
          w, rp->color_count, rp->color_formats, NULL, NULL, rp->depth_format,
          VK_ATTACHMENT_LOAD_OP_LOAD, VK_ATTACHMENT_STORE_OP_STORE, rp->stencil_format,
          VK_ATTACHMENT_LOAD_OP_LOAD, VK_ATTACHMENT_STORE_OP_STORE, rp->sample_count);
      if (rp->compat_render_pass == VK_NULL_HANDLE) return VK_NULL_HANDLE;
    }
    use_rp = rp->compat_render_pass;
  }
  vk_rpso_compile_desc_t desc;
  if (!fill_rpso_compile_desc(rp, topo_class, fill_mode, depth_clamp, uses_legacy_rp, use_rp,
                              false, &desc)) {
    return VK_NULL_HANDLE;
  }
  desc.frag_shader = rp->spec_frag_shader;
  desc.is_header_spec = true;
  desc.header_spec_count = hcount;
  for (uint32_t e = 0u; e < hcount; e++) {
    desc.header_spec_ids[e] = rp->header_spec.entries[e].spec_id;
    desc.header_spec_vals[e] = spec_vals[e];
  }
  VkPipeline pipe = create_vk_render_pipeline_from_desc(w, &desc);
  if (pipe == VK_NULL_HANDLE) return VK_NULL_HANDLE;
  kido_vk_cache_mark_dirty(&w->pipe_cache, monotonic_ns());
  if (!rpso_push_spec_variant_lru(w, slot, rp, topo_class, fill_mode, depth_clamp, uses_legacy_rp,
                                  spec_vals, VK_PIPE_STATE_READY, pipe)) {
    vkDestroyPipeline(w->device, pipe, NULL);
    return VK_NULL_HANDLE;
  }
  return pipe;
}

static bool rpso_push_storage_fmt_variant_lru(
    worker_t *w,
    vk_cmd_slot_t *slot,
    vk_render_pipeline_t *rp,
    uint32_t topo_class,
    uint32_t fill_mode,
    uint32_t depth_clamp,
    bool uses_legacy_rp,
    const VkFormat storage_fmts[2][KMTL_VK_MAX_GFX_TEXTURES],
    VkShaderModule vtx_spec_shader,
    VkShaderModule frag_spec_shader,
    VkPipeline pipe) {
  uint64_t stamp = ++rp->variant_use_clock;
  if (rp->num_variants >= KMTL_DEF_MAX_RPSO_SPEC_VARIANTS) {
    size_t lru = SIZE_MAX;
    for (size_t i = 0; i < rp->num_variants; i++) {
      if (!rp->variants[i].has_storage_fmt_spec || rp->variants[i].state == VK_PIPE_STATE_PENDING) {
        continue;
      }
      if (lru == SIZE_MAX || rp->variants[i].last_used < rp->variants[lru].last_used) {
        lru = i;
      }
    }
    if (lru == SIZE_MAX) return false;
    vk_rpso_variant_t *old_v = &rp->variants[lru];
    if (slot) {
      size_t p_before = slot->n_deferred_pipes;
      size_t s_before = slot->n_deferred_shaders;
      bool ok = true;
      if (old_v->pipeline != VK_NULL_HANDLE) {
        ok = ok && slot_push_deferred_pipe(slot, old_v->pipeline);
      }
      if (old_v->vtx_spec_shader != VK_NULL_HANDLE) {
        ok = ok && slot_push_deferred_shader(slot, old_v->vtx_spec_shader);
      }
      if (old_v->frag_spec_shader != VK_NULL_HANDLE) {
        ok = ok && slot_push_deferred_shader(slot, old_v->frag_spec_shader);
      }
      if (!ok) {
        slot->n_deferred_pipes = p_before;
        slot->n_deferred_shaders = s_before;
        return false;
      }
    } else if (rp->inflight_refs == 0u) {
      if (old_v->pipeline != VK_NULL_HANDLE) vkDestroyPipeline(w->device, old_v->pipeline, NULL);
      if (old_v->vtx_spec_shader != VK_NULL_HANDLE) {
        vkDestroyShaderModule(w->device, old_v->vtx_spec_shader, NULL);
      }
      if (old_v->frag_spec_shader != VK_NULL_HANDLE) {
        vkDestroyShaderModule(w->device, old_v->frag_spec_shader, NULL);
      }
    } else {
      return false;
    }
    memset(old_v, 0, sizeof(*old_v));
    old_v->topo_class = topo_class;
    old_v->fill_mode = fill_mode;
    old_v->depth_clamp = depth_clamp;
    old_v->uses_legacy_rp = uses_legacy_rp;
    old_v->has_storage_fmt_spec = true;
    memcpy(old_v->storage_fmts, storage_fmts, sizeof(old_v->storage_fmts));
    old_v->vtx_spec_shader = vtx_spec_shader;
    old_v->frag_spec_shader = frag_spec_shader;
    old_v->last_used = stamp;
    old_v->state = VK_PIPE_STATE_READY;
    old_v->pipeline = pipe;
    return true;
  }
  if (rp->num_variants == rp->variants_cap) {
    size_t ncap = 0u;
    vk_rpso_variant_t *nv = (vk_rpso_variant_t *)safe_grow_array(
        rp->variants, rp->variants_cap, 16u, sizeof(*nv), &ncap, false);
    if (!nv) return false;
    rp->variants = nv;
    rp->variants_cap = ncap;
  }
  vk_rpso_variant_t *v = &rp->variants[rp->num_variants++];
  memset(v, 0, sizeof(*v));
  v->topo_class = topo_class;
  v->fill_mode = fill_mode;
  v->depth_clamp = depth_clamp;
  v->uses_legacy_rp = uses_legacy_rp;
  v->has_storage_fmt_spec = true;
  memcpy(v->storage_fmts, storage_fmts, sizeof(v->storage_fmts));
  v->vtx_spec_shader = vtx_spec_shader;
  v->frag_spec_shader = frag_spec_shader;
  v->last_used = stamp;
  v->state = VK_PIPE_STATE_READY;
  v->pipeline = pipe;
  return true;
}

VkPipeline get_or_create_render_storage_fmt_variant(worker_t *w,
                                                    vk_cmd_slot_t *slot,
                                                    vk_render_pipeline_t *rp,
                                                    uint32_t topo_class,
                                                    uint32_t fill_mode,
                                                    uint32_t depth_clamp,
                                                    bool uses_legacy_rp,
                                                    const ptrdiff_t *vtx_tex_idx,
                                                    const ptrdiff_t *frag_tex_idx) {
  if (!w || !rp || (!rp->vtx_needs_storage_fmt_spec && !rp->frag_needs_storage_fmt_spec)) {
    return VK_NULL_HANDLE;
  }

  VkFormat cur_fmts[2][KMTL_VK_MAX_GFX_TEXTURES];
  memset(cur_fmts, 0, sizeof(cur_fmts));
  if (rp->vtx_needs_storage_fmt_spec) {
    for (uint32_t tm = rp->vtx_spv.storage_tex_mask[0]; tm != 0u; tm &= (tm - 1u)) {
      uint32_t ts = (uint32_t)__builtin_ctz(tm);
      if (vtx_tex_idx && vtx_tex_idx[ts] >= 0 && (size_t)vtx_tex_idx[ts] < w->textures_cap &&
          w->textures[vtx_tex_idx[ts]].active) {
        cur_fmts[0][ts] = w->textures[vtx_tex_idx[ts]].pixfmt.vk_format;
      } else {
        cur_fmts[0][ts] = VK_FORMAT_R8G8B8A8_UNORM;
      }
    }
  }
  if (rp->frag_needs_storage_fmt_spec) {
    for (uint32_t tm = rp->frag_spv.storage_tex_mask[1]; tm != 0u; tm &= (tm - 1u)) {
      uint32_t ts = (uint32_t)__builtin_ctz(tm);
      if (frag_tex_idx && frag_tex_idx[ts] >= 0 && (size_t)frag_tex_idx[ts] < w->textures_cap &&
          w->textures[frag_tex_idx[ts]].active) {
        cur_fmts[1][ts] = w->textures[frag_tex_idx[ts]].pixfmt.vk_format;
      } else {
        cur_fmts[1][ts] = VK_FORMAT_R8G8B8A8_UNORM;
      }
    }
  }

  for (size_t i = 0u; i < rp->num_variants; i++) {
    vk_rpso_variant_t *v = &rp->variants[i];
    if (v->has_storage_fmt_spec &&
        v->topo_class == topo_class &&
        v->fill_mode == fill_mode &&
        v->depth_clamp == depth_clamp &&
        v->uses_legacy_rp == uses_legacy_rp &&
        memcmp(v->storage_fmts, cur_fmts, sizeof(cur_fmts)) == 0) {
      v->last_used = ++rp->variant_use_clock;
      return v->pipeline;
    }
  }

  VkShaderModule owned_vtx_shader = VK_NULL_HANDLE;
  VkShaderModule owned_frag_shader = VK_NULL_HANDLE;
  VkShaderModule use_vtx_shader = rp->vtx_shader;
  VkShaderModule use_frag_shader = rp->frag_shader;

  if (rp->vtx_needs_storage_fmt_spec) {
    if (!rp->vtx_spec || !rp->vtx_spec->spirv || rp->vtx_spec->spirv_bytes < 20u) {
      return VK_NULL_HANDLE;
    }
    uint32_t *spec_words = NULL;
    size_t spec_bytes = 0u;
    if (!kido_vk_spv_specialize_storage_images(
            rp->vtx_spec->spirv, rp->vtx_spec->spirv_bytes, 0u, cur_fmts[0],
            w->has_storage_image_extended_formats,
            !w->has_storage_image_write_without_format,
            !w->has_storage_image_read_without_format,
            &spec_words, &spec_bytes, NULL)) {
      return VK_NULL_HANDLE;
    }
    VkShaderModuleCreateInfo smci = {
        .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
        .codeSize = spec_bytes,
        .pCode = spec_words,
    };
    VkResult svr = vkCreateShaderModule(w->device, &smci, NULL, &owned_vtx_shader);
    free(spec_words);
    if (svr != VK_SUCCESS || owned_vtx_shader == VK_NULL_HANDLE) {
      return VK_NULL_HANDLE;
    }
    use_vtx_shader = owned_vtx_shader;
  }

  if (rp->frag_needs_storage_fmt_spec) {
    const uint32_t *fsrc = rp->linked_frag_spirv
                               ? rp->linked_frag_spirv
                               : (rp->frag_spec ? rp->frag_spec->spirv : NULL);
    size_t fbytes = rp->linked_frag_spirv
                        ? rp->linked_frag_spirv_bytes
                        : (rp->frag_spec ? rp->frag_spec->spirv_bytes : 0u);
    if (!fsrc || fbytes < 20u) {
      if (owned_vtx_shader) vkDestroyShaderModule(w->device, owned_vtx_shader, NULL);
      return VK_NULL_HANDLE;
    }
    uint32_t *spec_words = NULL;
    size_t spec_bytes = 0u;
    if (!kido_vk_spv_specialize_storage_images(
            fsrc, fbytes, 1u, cur_fmts[1],
            w->has_storage_image_extended_formats,
            !w->has_storage_image_write_without_format,
            !w->has_storage_image_read_without_format,
            &spec_words, &spec_bytes, NULL)) {
      if (owned_vtx_shader) vkDestroyShaderModule(w->device, owned_vtx_shader, NULL);
      return VK_NULL_HANDLE;
    }
    VkShaderModuleCreateInfo smci = {
        .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
        .codeSize = spec_bytes,
        .pCode = spec_words,
    };
    VkResult svr = vkCreateShaderModule(w->device, &smci, NULL, &owned_frag_shader);
    free(spec_words);
    if (svr != VK_SUCCESS || owned_frag_shader == VK_NULL_HANDLE) {
      if (owned_vtx_shader) vkDestroyShaderModule(w->device, owned_vtx_shader, NULL);
      return VK_NULL_HANDLE;
    }
    use_frag_shader = owned_frag_shader;
  }

  VkRenderPass use_rp = VK_NULL_HANDLE;
  if (uses_legacy_rp) {
    if (rp->compat_render_pass == VK_NULL_HANDLE) {
      rp->compat_render_pass = create_fbfetch_render_pass(
          w, rp->color_count, rp->color_formats, NULL, NULL, rp->depth_format,
          VK_ATTACHMENT_LOAD_OP_LOAD, VK_ATTACHMENT_STORE_OP_STORE, rp->stencil_format,
          VK_ATTACHMENT_LOAD_OP_LOAD, VK_ATTACHMENT_STORE_OP_STORE, rp->sample_count);
      if (rp->compat_render_pass == VK_NULL_HANDLE) {
        if (owned_vtx_shader) vkDestroyShaderModule(w->device, owned_vtx_shader, NULL);
        if (owned_frag_shader) vkDestroyShaderModule(w->device, owned_frag_shader, NULL);
        return VK_NULL_HANDLE;
      }
    }
    use_rp = rp->compat_render_pass;
  }

  vk_rpso_compile_desc_t desc;
  if (!fill_rpso_compile_desc(rp, topo_class, fill_mode, depth_clamp, uses_legacy_rp, use_rp,
                              false, &desc)) {
    if (owned_vtx_shader) vkDestroyShaderModule(w->device, owned_vtx_shader, NULL);
    if (owned_frag_shader) vkDestroyShaderModule(w->device, owned_frag_shader, NULL);
    return VK_NULL_HANDLE;
  }
  desc.vtx_shader = use_vtx_shader;
  desc.frag_shader = use_frag_shader;
  VkPipeline pipe = create_vk_render_pipeline_from_desc(w, &desc);
  if (pipe == VK_NULL_HANDLE) {
    if (owned_vtx_shader) vkDestroyShaderModule(w->device, owned_vtx_shader, NULL);
    if (owned_frag_shader) vkDestroyShaderModule(w->device, owned_frag_shader, NULL);
    return VK_NULL_HANDLE;
  }
  kido_vk_cache_mark_dirty(&w->pipe_cache, monotonic_ns());
  if (!rpso_push_storage_fmt_variant_lru(w, slot, rp, topo_class, fill_mode, depth_clamp,
                                         uses_legacy_rp, cur_fmts, owned_vtx_shader,
                                         owned_frag_shader, pipe)) {
    vkDestroyPipeline(w->device, pipe, NULL);
    if (owned_vtx_shader) vkDestroyShaderModule(w->device, owned_vtx_shader, NULL);
    if (owned_frag_shader) vkDestroyShaderModule(w->device, owned_frag_shader, NULL);
    return VK_NULL_HANDLE;
  }
  return pipe;
}

bool validate_tg_dims(const worker_t *w, const vk_pipeline_t *pso, uint64_t tx, uint64_t ty, uint64_t tz) {
  if (tx == 0 || ty == 0 || tz == 0) return false;
  if (tx > w->props.limits.maxComputeWorkGroupSize[0] ||
      ty > w->props.limits.maxComputeWorkGroupSize[1] ||
      tz > w->props.limits.maxComputeWorkGroupSize[2]) {
    return false;
  }
  uint64_t max_inv = pso->max_tg ? pso->max_tg : w->props.limits.maxComputeWorkGroupInvocations;
  uint64_t xy = tx * ty;
  if (xy > max_inv || tz > max_inv / xy) return false;
  return true;
}

void worker_note_air2_compile(worker_t *w,
                              bool is_binary,
                              const uint32_t *spirv,
                              size_t spirv_bytes) {
  if (!w) return;
  if (!is_binary) {
    w->stats.air2_fallback_compiles++;
    return;
  }
  if (spirv && spirv_bytes >= 12u) {
    uint32_t gen = spirv[2];
    if (gen == 28u || (gen >> 16) == 28u) {
      w->stats.air2_naga_compiles++;
      return;
    }
    if (gen == 0u) {
      w->stats.air2_llvm_compiles++;
      return;
    }
  }
  w->stats.air2_fallback_compiles++;
}

static bool collect_compute_dsl_bindings(const worker_t *w,
                                         uint32_t binding_mask,
                                         const kido_spv_info_t *spv,
                                         VkDescriptorSetLayoutBinding out_bindings[KMTL_VK_MAX_SPV_BINDINGS],
                                         uint32_t *out_nb,
                                         bool *out_is_push) {
  uint32_t nb = 0u;
  bool has_as = false;
  for (uint32_t s = 0u; s < KMTL_MAX_BUFFER_SLOTS; s++) {
    if (!(binding_mask & (1u << s))) continue;
    if (nb >= KMTL_VK_MAX_SPV_BINDINGS) return false;
    out_bindings[nb++] = (VkDescriptorSetLayoutBinding){
        .binding = s,
        .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
        .descriptorCount = 1u,
        .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
    };
  }
  if (spv) {
    for (uint32_t i = 0u; i < spv->num_bindings; i++) {
      if (spv->bindings[i].set != 0u) continue;
      uint32_t b = spv->bindings[i].binding;
      if (b < KMTL_MAX_BUFFER_SLOTS && (binding_mask & (1u << b))) continue;
      bool dup = false;
      for (uint32_t j = 0u; j < nb; j++) {
        if (out_bindings[j].binding == b) {
          dup = true;
          break;
        }
      }
      if (dup) continue;
      if (nb >= KMTL_VK_MAX_SPV_BINDINGS) return false;
      if (spv->bindings[i].desc_type == VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR) {
        has_as = true;
      }
      out_bindings[nb++] = (VkDescriptorSetLayoutBinding){
          .binding = b,
          .descriptorType = spv->bindings[i].desc_type,
          .descriptorCount = 1u,
          .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
      };
    }
  }
  /* Canonicalize binding order so equivalent pipelines share one VkPipelineLayout. */
  for (uint32_t i = 1u; i < nb; i++) {
    VkDescriptorSetLayoutBinding cur = out_bindings[i];
    uint32_t j = i;
    while (j > 0u && out_bindings[j - 1u].binding > cur.binding) {
      out_bindings[j] = out_bindings[j - 1u];
      j--;
    }
    out_bindings[j] = cur;
  }
  *out_nb = nb;
  *out_is_push = w->has_push_descriptors && !has_as && nb > 0u && nb <= w->max_push_descriptors;
  return true;
}

static uint64_t hash_compute_layout_key(const VkDescriptorSetLayoutBinding *bindings,
                                        uint32_t nb,
                                        uint32_t pcr_size,
                                        bool ds_is_push) {
  uint64_t h = 14695981039346656037ULL;
  h = (h ^ (uint64_t)nb) * 1099511628211ULL;
  h = (h ^ (uint64_t)pcr_size) * 1099511628211ULL;
  h = (h ^ (uint64_t)(ds_is_push ? 1u : 0u)) * 1099511628211ULL;
  for (uint32_t i = 0u; i < nb; i++) {
    h = (h ^ (uint64_t)bindings[i].binding) * 1099511628211ULL;
    h = (h ^ (uint64_t)bindings[i].descriptorType) * 1099511628211ULL;
  }
  return h;
}

bool worker_acquire_comp_layout(worker_t *w,
                                uint32_t binding_mask,
                                const kido_spv_info_t *spv,
                                uint32_t pcr_size,
                                VkDescriptorSetLayout *out_dsl,
                                VkPipelineLayout *out_pl,
                                bool *out_is_push) {
  *out_dsl = VK_NULL_HANDLE;
  *out_pl = VK_NULL_HANDLE;
  if (out_is_push) *out_is_push = false;

  VkDescriptorSetLayoutBinding bindings[KMTL_VK_MAX_SPV_BINDINGS];
  uint32_t nb = 0u;
  bool use_push = false;
  if (!collect_compute_dsl_bindings(w, binding_mask, spv, bindings, &nb, &use_push)) {
    return false;
  }
  uint64_t key_hash = hash_compute_layout_key(bindings, nb, pcr_size, use_push);

  for (size_t i = 0u; i < w->comp_layouts_len; i++) {
    vk_comp_layout_entry_t *e = &w->comp_layouts[i];
    if (e->ref_count == 0u || e->hash != key_hash || e->binding_count != nb ||
        e->pcr_size != pcr_size || e->ds_is_push != use_push) {
      continue;
    }
    bool same = true;
    for (uint32_t b = 0u; b < nb; b++) {
      if (e->bindings[b].binding != bindings[b].binding ||
          e->bindings[b].descriptorType != bindings[b].descriptorType) {
        same = false;
        break;
      }
    }
    if (same && e->ref_count < UINT32_MAX) {
      e->ref_count++;
      *out_dsl = e->ds_layout;
      *out_pl = e->pipe_layout;
      if (out_is_push) *out_is_push = e->ds_is_push;
      return true;
    }
  }

  VkDescriptorSetLayoutCreateInfo dslci = {
      .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
      .flags = use_push ? VK_DESCRIPTOR_SET_LAYOUT_CREATE_PUSH_DESCRIPTOR_BIT_KHR : 0u,
      .bindingCount = nb,
      .pBindings = nb ? bindings : NULL,
  };
  VkDescriptorSetLayout dsl = VK_NULL_HANDLE;
  if (vkCreateDescriptorSetLayout(w->device, &dslci, NULL, &dsl) != VK_SUCCESS) {
    return false;
  }

  VkPushConstantRange pcr = {
      .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
      .offset = 0u,
      .size = pcr_size,
  };
  VkPipelineLayoutCreateInfo plci = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
      .setLayoutCount = 1u,
      .pSetLayouts = &dsl,
      .pushConstantRangeCount = (pcr_size > 0u) ? 1u : 0u,
      .pPushConstantRanges = (pcr_size > 0u) ? &pcr : NULL,
  };
  VkPipelineLayout pl = VK_NULL_HANDLE;
  if (vkCreatePipelineLayout(w->device, &plci, NULL, &pl) != VK_SUCCESS) {
    vkDestroyDescriptorSetLayout(w->device, dsl, NULL);
    return false;
  }

  if (w->comp_layouts_len == w->comp_layouts_cap) {
    size_t ncap = 0u;
    vk_comp_layout_entry_t *ne = (vk_comp_layout_entry_t *)safe_grow_array(
        w->comp_layouts, w->comp_layouts_cap, 32u, sizeof(*ne), &ncap, true);
    if (ne) {
      w->comp_layouts = ne;
      w->comp_layouts_cap = ncap;
    }
  }
  if (w->comp_layouts_len < w->comp_layouts_cap) {
    vk_comp_layout_entry_t *e = &w->comp_layouts[w->comp_layouts_len++];
    memset(e, 0, sizeof(*e));
    e->binding_count = nb;
    e->pcr_size = pcr_size;
    e->ds_is_push = use_push;
    e->hash = key_hash;
    if (nb > 0u) memcpy(e->bindings, bindings, (size_t)nb * sizeof(*bindings));
    e->ds_layout = dsl;
    e->pipe_layout = pl;
    e->ref_count = 1u;
  }
  *out_dsl = dsl;
  *out_pl = pl;
  if (out_is_push) *out_is_push = use_push;
  return true;
}

void worker_release_comp_layout(worker_t *w,
                                VkDescriptorSetLayout dsl,
                                VkPipelineLayout pl) {
  if (!w || !w->device) return;
  for (size_t i = 0u; i < w->comp_layouts_len; i++) {
    vk_comp_layout_entry_t *e = &w->comp_layouts[i];
    if (e->ds_layout == dsl && e->pipe_layout == pl) {
      if (e->ref_count > 1u) {
        e->ref_count--;
        return;
      }
      if (e->pipe_layout) vkDestroyPipelineLayout(w->device, e->pipe_layout, NULL);
      if (e->ds_layout) vkDestroyDescriptorSetLayout(w->device, e->ds_layout, NULL);
      w->comp_layouts[i] = w->comp_layouts[--w->comp_layouts_len];
      return;
    }
  }
  if (pl) vkDestroyPipelineLayout(w->device, pl, NULL);
  if (dsl) vkDestroyDescriptorSetLayout(w->device, dsl, NULL);
}

void worker_destroy_comp_layouts(worker_t *w) {
  if (!w) return;
  if (w->device) {
    for (size_t i = 0u; i < w->comp_layouts_len; i++) {
      if (w->comp_layouts[i].pipe_layout) {
        vkDestroyPipelineLayout(w->device, w->comp_layouts[i].pipe_layout, NULL);
      }
      if (w->comp_layouts[i].ds_layout) {
        vkDestroyDescriptorSetLayout(w->device, w->comp_layouts[i].ds_layout, NULL);
      }
    }
  }
  free(w->comp_layouts);
  w->comp_layouts = NULL;
  w->comp_layouts_len = 0u;
  w->comp_layouts_cap = 0u;
}

bool create_stage_dsl(worker_t *w,
                             const kido_spv_info_t *spv,
                             uint32_t target_set,
                             VkShaderStageFlags stage_flags,
                             bool allow_push,
                             VkDescriptorSetLayout *out_dsl,
                             bool *out_is_push) {
  VkDescriptorSetLayoutBinding bindings[KMTL_VK_MAX_SPV_BINDINGS];
  uint32_t nb = 0;
  bool has_as = false;
  if (spv) {
    for (uint32_t i = 0; i < spv->num_bindings && nb < KMTL_VK_MAX_SPV_BINDINGS; i++) {
      if (spv->bindings[i].set != target_set) continue;
      /* Deduplicate identical binding indices cleanly. */
      bool dup = false;
      for (uint32_t j = 0; j < nb; j++) {
        if (bindings[j].binding == spv->bindings[i].binding) { dup = true; break; }
      }
      if (dup) continue;
      if (spv->bindings[i].desc_type == VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR) {
        has_as = true;
      }
      bindings[nb++] = (VkDescriptorSetLayoutBinding){
          .binding = spv->bindings[i].binding,
          .descriptorType = spv->bindings[i].desc_type,
          .descriptorCount = 1,
          .stageFlags = stage_flags,
      };
    }
  }
  bool use_push = allow_push && w->has_push_descriptors && !has_as && nb > 0u &&
                  nb <= w->max_push_descriptors;
  VkDescriptorSetLayoutCreateInfo dslci = {
      .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
      .flags = use_push ? VK_DESCRIPTOR_SET_LAYOUT_CREATE_PUSH_DESCRIPTOR_BIT_KHR : 0u,
      .bindingCount = nb,
      .pBindings = nb ? bindings : NULL,
  };
  if (out_is_push) *out_is_push = use_push;
  return vkCreateDescriptorSetLayout(w->device, &dslci, NULL, out_dsl) == VK_SUCCESS;
}

static bool ensure_fn_spec_varyings(worker_t *w, vk_fn_spec_t *spec) {
  if (!w || !spec) return false;
  if (spec->varyings_parsed) return spec->varyings != NULL;
  if (!spec->is_binary || !spec->lib_blob || !spec->lib_blob->payload ||
      spec->lib_blob->payload_len == 0u) {
    return false;
  }
  if (spec->fn_type != KMTL_FN_TYPE_VERTEX && spec->fn_type != KMTL_FN_TYPE_FRAGMENT) {
    return false;
  }
  air2_target_caps_t caps;
  if (!build_worker_air2_caps_for_stage(w, spec->fn_type, &caps)) return false;
  caps.max_immediate_bytes = 0u;
  char *wgsl = NULL;
  size_t wgsl_len = 0u;
  char err[256] = {0};
  if (!compile_metallib_wgsl_sandboxed(w, spec->lib_blob->payload,
                                       spec->lib_blob->payload_len,
                                       spec->name, &caps, &wgsl, &wgsl_len, err, sizeof(err))) {
    return false;
  }
  kido_vk_varying_list_t *list = (kido_vk_varying_list_t *)calloc(1, sizeof(*list));
  if (!list) {
    free(wgsl);
    return false;
  }
  bool ok = kido_vk_wgsl_parse_varyings(wgsl, wgsl_len, spec->fn_type == KMTL_FN_TYPE_VERTEX, list);
  free(wgsl);
  if (!ok) {
    free(list);
    return false;
  }
  if (memmem(spec->lib_blob->payload, spec->lib_blob->payload_len, "user(locn", 9u) != NULL) {
    list->has_explicit_locations = true;
  }
  spec->varyings = list;
  spec->varyings_parsed = true;
  return true;
}

bool vk_rpso_link_frag_spirv(worker_t *w,
                             vk_fn_spec_t *vtx_spec,
                             vk_fn_spec_t *frag_spec,
                             uint32_t **out_words,
                             size_t *out_bytes) {
  if (out_words) *out_words = NULL;
  if (out_bytes) *out_bytes = 0u;
  if (!w || !vtx_spec || !frag_spec || !out_words || !out_bytes) return false;
  if (!vtx_spec->is_binary || !frag_spec->is_binary || !frag_spec->spirv ||
      !kido_vk_spv_has_input_locations(frag_spec->spirv, frag_spec->spirv_bytes)) {
    return true;
  }
  if (!vtx_spec->lib_blob || !vtx_spec->lib_blob->payload ||
      !frag_spec->lib_blob || !frag_spec->lib_blob->payload) {
    return true;
  }
  if (!ensure_fn_spec_varyings(w, vtx_spec) || !ensure_fn_spec_varyings(w, frag_spec)) {
    return false;
  }
  uint32_t loc_map[KIDO_VK_MAX_VARYINGS];
  bool changed = false;
  if (!kido_vk_compute_varying_remap(vtx_spec->varyings, frag_spec->varyings,
                                     loc_map, KIDO_VK_MAX_VARYINGS, &changed)) {
    return false;
  }
  if (!changed) return true;
  return kido_vk_spv_remap_frag_input_locations(frag_spec->spirv, frag_spec->spirv_bytes,
                                                loc_map, KIDO_VK_MAX_VARYINGS,
                                                out_words, out_bytes);
}

bool handle_create_render_pipeline(worker_t *w,
                                          const struct kmtl_req_hdr *req,
                                          const uint8_t *in_payload,
                                          uint32_t in_len,
                                          uint32_t out_cap) {
  if (!has_client(w, req->client_id)) return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  if (!poll_retire_completed(w)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
    return false;
  }
  if (w->max_rpsos_per_client > 0) {
    if (count_client_render_pipelines(w, req->client_id) >= w->max_rpsos_per_client && w->slots_in_flight > 0) {
      if (!drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
    }
    if (count_client_render_pipelines(w, req->client_id) >= w->max_rpsos_per_client) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "render pipeline limit reached", out_cap);
    }
  }
  if (in_len < sizeof(struct kmtl_render_pipeline_desc) || in_len > 65536u) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid render pipeline descriptor size", out_cap);
  }
  struct kmtl_render_pipeline_desc rpd;
  memcpy(&rpd, in_payload, sizeof(rpd));
  if (rpd.num_vertex_attrs > KMTL_MAX_VERTEX_ATTRS ||
      rpd.num_vertex_layouts > KMTL_MAX_VERTEX_LAYOUTS ||
      rpd.label_len > 1024u ||
      rpd.input_primitive_topology > 3u) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid render pipeline descriptor counts", out_cap);
  }
  size_t need = sizeof(rpd) +
                (size_t)rpd.num_vertex_attrs * sizeof(struct kmtl_vertex_attr_desc) +
                (size_t)rpd.num_vertex_layouts * sizeof(struct kmtl_vertex_layout_desc) +
                (size_t)rpd.label_len;
  if (need != in_len) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "malformed render pipeline descriptor length", out_cap);
  }

  vk_function_t *vtx_fn = find_function(w, rpd.vertex_fn_handle, req->client_id);
  if (!vtx_fn) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown vertex function handle", out_cap);
  if (vtx_fn->fn_type != KMTL_FN_TYPE_VERTEX) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "vertexFunction is not a vertex shader", out_cap);
  }
  vk_function_t *frag_fn = NULL;
  if (rpd.fragment_fn_handle != 0) {
    frag_fn = find_function(w, rpd.fragment_fn_handle, req->client_id);
    if (!frag_fn) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown fragment function handle", out_cap);
    if (frag_fn->fn_type != KMTL_FN_TYPE_FRAGMENT) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "fragmentFunction is not a fragment shader", out_cap);
    }
  }

  uint32_t samples = rpd.raster_sample_count ? rpd.raster_sample_count : 1u;
  VkSampleCountFlagBits vk_samples = VK_SAMPLE_COUNT_1_BIT;
  if (!kido_vk_map_sample_count(samples, &vk_samples)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "unsupported rasterSampleCount", out_cap);
  }

  vk_render_pipeline_t tmp;
  memset(&tmp, 0, sizeof(tmp));
  tmp.sample_count = samples;
  tmp.alpha_to_coverage = (rpd.flags & KMTL_RPSO_FLAG_ALPHA_TO_COVERAGE) != 0;
  tmp.alpha_to_one = (rpd.flags & KMTL_RPSO_FLAG_ALPHA_TO_ONE) != 0;
  tmp.raster_enabled = (rpd.flags & KMTL_RPSO_FLAG_RASTER_ENABLED) != 0;
  tmp.default_topo_class = (rpd.input_primitive_topology == 1u)   ? 0u
                           : (rpd.input_primitive_topology == 2u) ? 1u
                                                                  : 2u;

  /* Parse color attachments & blend states. */
  uint32_t color_count = 0;
  for (uint32_t i = 0; i < KMTL_MAX_COLOR_ATTACHMENTS; i++) {
    const struct kmtl_render_color_attach_desc *ca = &rpd.color_attachments[i];
    tmp.color_formats[i] = VK_FORMAT_UNDEFINED;
    tmp.color_blends[i] = (VkPipelineColorBlendAttachmentState){
        .blendEnable = VK_FALSE,
        .colorWriteMask = VK_COLOR_COMPONENT_R_BIT | VK_COLOR_COMPONENT_G_BIT |
                          VK_COLOR_COMPONENT_B_BIT | VK_COLOR_COMPONENT_A_BIT,
    };
    if (ca->pixel_format == 0 && !ca->blending_enabled && ca->write_mask == 0) continue;
    kido_vk_pixfmt_t pf;
    bool has_pf = false;
    if (ca->pixel_format != 0) {
      if (!kido_vk_map_pixel_format_ex(ca->pixel_format, worker_fmt_flags(w), &pf) || pf.is_depth || pf.is_stencil) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid color attachment pixel format", out_cap);
      }
      tmp.color_formats[i] = pf.vk_format;
      has_pf = true;
      color_count = i + 1u;
    }
    VkBlendOp rgb_op, alpha_op;
    VkBlendFactor src_rgb, dst_rgb, src_a, dst_a;
    if (!kido_vk_map_blend_op(ca->rgb_blend_op, &rgb_op) ||
        !kido_vk_map_blend_op(ca->alpha_blend_op, &alpha_op) ||
        !kido_vk_map_blend_factor(ca->src_rgb_blend, &src_rgb) ||
        !kido_vk_map_blend_factor(ca->dst_rgb_blend, &dst_rgb) ||
        !kido_vk_map_blend_factor(ca->src_alpha_blend, &src_a) ||
        !kido_vk_map_blend_factor(ca->dst_alpha_blend, &dst_a)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid color attachment blend settings", out_cap);
    }
    tmp.color_blends[i] = (VkPipelineColorBlendAttachmentState){
        .blendEnable = (ca->blending_enabled != 0) ? VK_TRUE : VK_FALSE,
        .srcColorBlendFactor = src_rgb,
        .dstColorBlendFactor = dst_rgb,
        .colorBlendOp = rgb_op,
        .srcAlphaBlendFactor = src_a,
        .dstAlphaBlendFactor = dst_a,
        .alphaBlendOp = alpha_op,
        .colorWriteMask = kido_vk_map_color_write_mask_for_format(has_pf ? &pf : NULL, ca->write_mask),
    };
  }
  tmp.color_count = color_count;

  tmp.depth_format = VK_FORMAT_UNDEFINED;
  tmp.stencil_format = VK_FORMAT_UNDEFINED;
  if (rpd.depth_pixel_format != 0) {
    kido_vk_pixfmt_t dpf;
    if (!kido_vk_map_pixel_format_ex(rpd.depth_pixel_format, worker_fmt_flags(w), &dpf) || !dpf.is_depth) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid depth attachment pixel format", out_cap);
    }
    tmp.depth_format = dpf.vk_format;
  }
  if (rpd.stencil_pixel_format != 0) {
    kido_vk_pixfmt_t spf;
    if (!kido_vk_map_pixel_format_ex(rpd.stencil_pixel_format, worker_fmt_flags(w), &spf) || !spf.is_stencil) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid stencil attachment pixel format", out_cap);
    }
    tmp.stencil_format = spf.vk_format;
  }
  if (tmp.depth_format != VK_FORMAT_UNDEFINED && tmp.stencil_format != VK_FORMAT_UNDEFINED &&
      tmp.depth_format != tmp.stencil_format) {
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP,
                    "mismatched separate depth and stencil formats unsupported on Vulkan", out_cap);
  }

  /* Parse and validate vertex attributes & vertex buffer layouts. */
  size_t pos = sizeof(rpd);
  tmp.num_vtx_attrs = rpd.num_vertex_attrs;
  for (uint32_t i = 0; i < rpd.num_vertex_attrs; i++) {
    memcpy(&tmp.vtx_attrs[i], in_payload + pos, sizeof(struct kmtl_vertex_attr_desc));
    pos += sizeof(struct kmtl_vertex_attr_desc);
  }
  tmp.num_vtx_layouts = rpd.num_vertex_layouts;
  for (uint32_t i = 0; i < rpd.num_vertex_layouts; i++) {
    memcpy(&tmp.vtx_layouts[i], in_payload + pos, sizeof(struct kmtl_vertex_layout_desc));
    pos += sizeof(struct kmtl_vertex_layout_desc);
  }
  if (!kido_vk_validate_vertex_desc_limits(tmp.vtx_attrs, tmp.num_vtx_attrs,
                                             tmp.vtx_layouts, tmp.num_vtx_layouts,
                                             &w->props.limits, &tmp.vtx_input_buf_mask)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid vertex attribute or layout descriptor", out_cap);
  }

  if ((vtx_fn->spv_info.uses_clip_distance && !w->has_shader_clip_distance) ||
      (frag_fn && frag_fn->spv_info.uses_clip_distance && !w->has_shader_clip_distance)) {
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "shader uses ClipDistance unsupported on this GPU", out_cap);
  }
  if ((vtx_fn->spv_info.uses_shader_layer && !w->has_shader_output_layer) ||
      (frag_fn && frag_fn->spv_info.uses_shader_layer && !w->has_shader_output_layer)) {
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "shader uses ShaderLayer unsupported on this GPU", out_cap);
  }
  if (frag_fn && frag_fn->spv_info.uses_stencil_export && !w->has_stencil_export) {
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "shader uses StencilExportEXT unsupported on this GPU", out_cap);
  }
  if (frag_fn && frag_fn->spv_info.uses_sample_shading && !w->has_sample_rate_shading) {
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "shader uses SampleRateShading unsupported on this GPU", out_cap);
  }
  if (!w->has_vertex_stores_and_atomics &&
      kido_spv_uses_storage_stores_or_atomics(&vtx_fn->spv_info, 0u)) {
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP,
                    "vertex shader storage writes or atomics unsupported on this GPU", out_cap);
  }

  bool vtx_needs_sfmt = stage_needs_storage_fmt_spec(w, &vtx_fn->spv_info, 0u);
  bool frag_needs_sfmt = frag_fn && stage_needs_storage_fmt_spec(w, &frag_fn->spv_info, 1u);
  tmp.vtx_needs_storage_fmt_spec = vtx_needs_sfmt;
  tmp.frag_needs_storage_fmt_spec = frag_needs_sfmt;

  if (!vtx_needs_sfmt) {
    VkShaderModuleCreateInfo vsmci = {
        .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
        .codeSize = vtx_fn->spirv_bytes,
        .pCode = vtx_fn->spirv,
    };
    if (vkCreateShaderModule(w->device, &vsmci, NULL, &tmp.vtx_shader) != VK_SUCCESS) {
      return send_err(w->sock_fd, KMTL_ERR_COMPILE, "vkCreateShaderModule(vertex) failed", out_cap);
    }
  }
  snprintf(tmp.vtx_entry, sizeof(tmp.vtx_entry), "%s",
           vtx_fn->spv_info.entry_name[0] ? vtx_fn->spv_info.entry_name : "main");
  tmp.vtx_spv = vtx_fn->spv_info;
  tmp.vtx_is_binary = vtx_fn->is_binary;

  uint32_t *remapped_frag_spv = NULL;
  size_t remapped_frag_bytes = 0u;
  if (frag_fn) {
    if (!vk_rpso_link_frag_spirv(w, vtx_fn->spec, frag_fn->spec,
                                 &remapped_frag_spv, &remapped_frag_bytes)) {
      if (tmp.vtx_shader) vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
      return send_err(w->sock_fd, KMTL_ERR_COMPILE,
                      "inter-stage varying linking failed for render pipeline", out_cap);
    }
    if (!frag_needs_sfmt) {
      const uint32_t *frag_spv_use = remapped_frag_spv ? remapped_frag_spv : frag_fn->spirv;
      size_t frag_bytes_use = remapped_frag_spv ? remapped_frag_bytes : frag_fn->spirv_bytes;
      VkShaderModuleCreateInfo fsmci = {
          .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
          .codeSize = frag_bytes_use,
          .pCode = frag_spv_use,
      };
      if (vkCreateShaderModule(w->device, &fsmci, NULL, &tmp.frag_shader) != VK_SUCCESS) {
        free(remapped_frag_spv);
        if (tmp.vtx_shader) vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
        return send_err(w->sock_fd, KMTL_ERR_COMPILE, "vkCreateShaderModule(fragment) failed", out_cap);
      }
    } else if (remapped_frag_spv) {
      tmp.linked_frag_spirv = remapped_frag_spv;
      tmp.linked_frag_spirv_bytes = remapped_frag_bytes;
      remapped_frag_spv = NULL;
    }
    tmp.has_frag = true;
    snprintf(tmp.frag_entry, sizeof(tmp.frag_entry), "%s",
             frag_fn->spv_info.entry_name[0] ? frag_fn->spv_info.entry_name : "main");
    tmp.frag_spv = frag_fn->spv_info;
    tmp.frag_is_binary = frag_fn->is_binary;
  }

  /* At most one set layout per VkPipelineLayout may use push descriptors; prefer fragment (set 1). */
  if (!create_stage_dsl(w, tmp.has_frag ? &tmp.frag_spv : NULL, 1u, VK_SHADER_STAGE_FRAGMENT_BIT,
                        true, &tmp.ds_layouts[1], &tmp.ds_is_push[1]) ||
      !create_stage_dsl(w, &tmp.vtx_spv, 0u, VK_SHADER_STAGE_VERTEX_BIT,
                        !tmp.ds_is_push[1], &tmp.ds_layouts[0], &tmp.ds_is_push[0])) {
    free(remapped_frag_spv);
    free(tmp.linked_frag_spirv);
    if (tmp.ds_layouts[0]) vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[0], NULL);
    if (tmp.ds_layouts[1]) vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[1], NULL);
    if (tmp.frag_shader) vkDestroyShaderModule(w->device, tmp.frag_shader, NULL);
    if (tmp.vtx_shader) vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
    return send_err(w->sock_fd, KMTL_ERR_COMPILE, "vkCreateDescriptorSetLayout(render) failed", out_cap);
  }

  if (frag_fn && frag_fn->immediate_size > 0u) {
    free(remapped_frag_spv);
    free(tmp.linked_frag_spirv);
    vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[0], NULL);
    vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[1], NULL);
    if (tmp.frag_shader) vkDestroyShaderModule(w->device, tmp.frag_shader, NULL);
    if (tmp.vtx_shader) vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
    return send_err(w->sock_fd, KMTL_ERR_COMPILE,
                    "fragment immediate push constants unsupported in render pipeline", out_cap);
  }
  if (vtx_fn->immediate_size > 0u) {
    if ((tmp.has_frag && tmp.frag_spv.has_push_constants) ||
        vtx_fn->immediate_size > w->props.limits.maxPushConstantsSize ||
        (vtx_fn->immediate_size & 3u) != 0u) {
      free(remapped_frag_spv);
      free(tmp.linked_frag_spirv);
      vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[0], NULL);
      vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[1], NULL);
      if (tmp.frag_shader) vkDestroyShaderModule(w->device, tmp.frag_shader, NULL);
      if (tmp.vtx_shader) vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
      return send_err(w->sock_fd, KMTL_ERR_COMPILE,
                      "incompatible vertex immediate push constant layout", out_cap);
    }
    tmp.vtx_immediate_slot = vtx_fn->immediate_slot;
    tmp.vtx_immediate_size = vtx_fn->immediate_size;
  }
  tmp.has_push_constants = tmp.vtx_spv.has_push_constants ||
                           (tmp.has_frag && tmp.frag_spv.has_push_constants) ||
                           (tmp.vtx_immediate_size > 0u);
  VkPushConstantRange pcr = {
      .stageFlags = (tmp.vtx_immediate_size > 0u)
                        ? VK_SHADER_STAGE_VERTEX_BIT
                        : (VK_SHADER_STAGE_VERTEX_BIT | VK_SHADER_STAGE_FRAGMENT_BIT),
      .offset = 0,
      .size = (tmp.vtx_immediate_size > 0u) ? tmp.vtx_immediate_size : 128u,
  };
  VkPipelineLayoutCreateInfo plci = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
      .setLayoutCount = 2,
      .pSetLayouts = tmp.ds_layouts,
      .pushConstantRangeCount = tmp.has_push_constants ? 1u : 0u,
      .pPushConstantRanges = tmp.has_push_constants ? &pcr : NULL,
  };
  if (vkCreatePipelineLayout(w->device, &plci, NULL, &tmp.pipe_layout) != VK_SUCCESS) {
    free(remapped_frag_spv);
    free(tmp.linked_frag_spirv);
    vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[0], NULL);
    vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[1], NULL);
    if (tmp.frag_shader) vkDestroyShaderModule(w->device, tmp.frag_shader, NULL);
    if (tmp.vtx_shader) vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
    return send_err(w->sock_fd, KMTL_ERR_COMPILE, "vkCreatePipelineLayout(render) failed", out_cap);
  }

  if (vtx_fn->num_consts > 0) {
    tmp.vtx_consts = malloc(vtx_fn->num_consts * sizeof(*tmp.vtx_consts));
    if (!tmp.vtx_consts) { free(remapped_frag_spv); goto rpso_oom; }
    memcpy(tmp.vtx_consts, vtx_fn->consts, vtx_fn->num_consts * sizeof(*tmp.vtx_consts));
    tmp.vtx_num_consts = vtx_fn->num_consts;
  }
  if (frag_fn && frag_fn->num_consts > 0) {
    tmp.frag_consts = malloc(frag_fn->num_consts * sizeof(*tmp.frag_consts));
    if (!tmp.frag_consts) { free(remapped_frag_spv); goto rpso_oom; }
    memcpy(tmp.frag_consts, frag_fn->consts, frag_fn->num_consts * sizeof(*tmp.frag_consts));
    tmp.frag_num_consts = frag_fn->num_consts;
  }

  if (tmp.has_frag && tmp.frag_spv.input_att_mask != 0u && !w->has_dynamic_rendering_local_read) {
    tmp.compat_render_pass = create_fbfetch_render_pass(
        w, tmp.color_count, tmp.color_formats, NULL, NULL, tmp.depth_format,
        VK_ATTACHMENT_LOAD_OP_LOAD, VK_ATTACHMENT_STORE_OP_STORE, tmp.stencil_format,
        VK_ATTACHMENT_LOAD_OP_LOAD, VK_ATTACHMENT_STORE_OP_STORE, tmp.sample_count);
    if (tmp.compat_render_pass == VK_NULL_HANDLE) {
      free(remapped_frag_spv);
      free(tmp.linked_frag_spirv);
      free(tmp.vtx_consts);
      free(tmp.frag_consts);
      vkDestroyPipelineLayout(w->device, tmp.pipe_layout, NULL);
      vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[0], NULL);
      vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[1], NULL);
      if (tmp.frag_shader) vkDestroyShaderModule(w->device, tmp.frag_shader, NULL);
      if (tmp.vtx_shader) vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
      return send_err(w->sock_fd, KMTL_ERR_COMPILE, "failed creating compat render pass for framebuffer fetch", out_cap);
    }
  }

  if (!vtx_needs_sfmt && !frag_needs_sfmt && w->enable_header_spec && frag_fn && frag_fn->spirv &&
      frag_fn->spirv_bytes >= 20u) {
    const uint32_t *hspec_src = remapped_frag_spv ? remapped_frag_spv : frag_fn->spirv;
    size_t hspec_bytes = remapped_frag_spv ? remapped_frag_bytes : frag_fn->spirv_bytes;
    uint32_t *spec_words = NULL;
    size_t spec_bytes = 0u;
    if (kido_vk_spv_specialize_header_selectors(hspec_src, hspec_bytes, 1u, false,
                                                &tmp.header_spec, &spec_words, &spec_bytes)) {
      VkShaderModuleCreateInfo ssmci = {
          .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
          .codeSize = spec_bytes,
          .pCode = spec_words,
      };
      if (vkCreateShaderModule(w->device, &ssmci, NULL, &tmp.spec_frag_shader) == VK_SUCCESS) {
        tmp.has_header_spec = true;
        fprintf(stderr,
                "kido-vk-worker: header specialization active for %s (%u selector words, bind_mask=0x%x)\n",
                frag_fn->name, tmp.header_spec.num_entries, tmp.header_spec.binding_mask);
      } else {
        memset(&tmp.header_spec, 0, sizeof(tmp.header_spec));
      }
      free(spec_words);
    }
  }
  free(remapped_frag_spv);
  remapped_frag_spv = NULL;

  bool init_legacy = (tmp.compat_render_pass != VK_NULL_HANDLE);
  bool defer_init_for_spec = tmp.has_header_spec || vtx_needs_sfmt || frag_needs_sfmt;
  bool do_async = !defer_init_for_spec && w->async_compiler.initialized && w->async_compiler.enabled;
  if (defer_init_for_spec) {
    /* Compile specialized variants on demand at draw time instead of blocking the worker on
       an unspecialized uber-shader or unspecialized storage image format compile. */
    tmp.init_state = VK_PIPE_STATE_READY;
  } else if (!do_async) {
    VkPipeline init_pipe = create_vk_render_pipeline_variant(
        w, &tmp, tmp.default_topo_class, 0u, 0u, tmp.compat_render_pass);
    if (init_pipe == VK_NULL_HANDLE) {
      free(tmp.linked_frag_spirv);
      free(tmp.vtx_consts);
      free(tmp.frag_consts);
      if (tmp.compat_render_pass) vkDestroyRenderPass(w->device, tmp.compat_render_pass, NULL);
      vkDestroyPipelineLayout(w->device, tmp.pipe_layout, NULL);
      vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[0], NULL);
      vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[1], NULL);
      if (tmp.spec_frag_shader) vkDestroyShaderModule(w->device, tmp.spec_frag_shader, NULL);
      if (tmp.frag_shader) vkDestroyShaderModule(w->device, tmp.frag_shader, NULL);
      if (tmp.vtx_shader) vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
      return send_err(w->sock_fd, KMTL_ERR_COMPILE, "vkCreateGraphicsPipelines failed", out_cap);
    }
    if (!rpso_push_variant(&tmp, tmp.default_topo_class, 0u, 0u, init_legacy, init_pipe)) {
      vkDestroyPipeline(w->device, init_pipe, NULL);
      goto rpso_oom;
    }
    tmp.init_state = VK_PIPE_STATE_READY;
  } else {
    if (!rpso_push_variant_state(&tmp, tmp.default_topo_class, 0u, 0u, init_legacy,
                                 VK_PIPE_STATE_PENDING, VK_NULL_HANDLE)) {
      goto rpso_oom;
    }
    tmp.init_state = VK_PIPE_STATE_PENDING;
  }

  size_t idx = w->render_pipelines_cap;
  for (size_t i = 0; i < w->render_pipelines_cap; i++) {
    if (!w->render_pipelines[i].active) { idx = i; break; }
  }
  if (idx == w->render_pipelines_cap) {
    size_t ncap = 0u;
    vk_render_pipeline_t *nrp = (vk_render_pipeline_t *)safe_grow_array(
        w->render_pipelines, w->render_pipelines_cap, 32u, sizeof(*nrp), &ncap, true);
    if (!nrp) {
      goto rpso_oom;
    }
    w->render_pipelines = nrp;
    w->render_pipelines_cap = ncap;
  }

  tmp.desc_payload = malloc(in_len);
  if (!tmp.desc_payload) goto rpso_oom;
  memcpy(tmp.desc_payload, in_payload, in_len);
  tmp.desc_len = in_len;

  if ((vtx_fn->spec && vtx_fn->spec->ref_count == UINT32_MAX) ||
      (frag_fn && frag_fn->spec && frag_fn->spec->ref_count == UINT32_MAX)) {
    free(tmp.desc_payload);
    tmp.desc_payload = NULL;
    goto rpso_oom;
  }
  uint64_t handle = 0u;
  if (!alloc_handle(w, false, &handle)) {
    free(tmp.desc_payload);
    tmp.desc_payload = NULL;
    goto rpso_oom;
  }
  tmp.active = true;
  tmp.handle = handle;
  tmp.internal_id = ++w->next_rpso_internal_id;
  if (tmp.internal_id == 0ULL) tmp.internal_id = ++w->next_rpso_internal_id;
  tmp.client_id = req->client_id;
  tmp.vtx_spec = fn_spec_retain(vtx_fn->spec);
  tmp.frag_spec = frag_fn ? fn_spec_retain(frag_fn->spec) : NULL;
  w->render_pipelines[idx] = tmp;

  if (do_async) {
    if (!async_compiler_enqueue_rpso(w, &w->render_pipelines[idx],
                                     w->render_pipelines[idx].default_topo_class,
                                     0u, 0u, init_legacy, true)) {
      /* Fallback to synchronous compile if async enqueue hits OOM. */
      VkPipeline init_pipe = create_vk_render_pipeline_variant(
          w, &w->render_pipelines[idx], w->render_pipelines[idx].default_topo_class, 0u, 0u,
          w->render_pipelines[idx].compat_render_pass);
      if (init_pipe == VK_NULL_HANDLE) {
        destroy_render_pipeline_slot_now(w, &w->render_pipelines[idx]);
        return send_err(w->sock_fd, KMTL_ERR_COMPILE, "vkCreateGraphicsPipelines failed", out_cap);
      }
      w->render_pipelines[idx].variants[0].pipeline = init_pipe;
      w->render_pipelines[idx].variants[0].state = VK_PIPE_STATE_READY;
      w->render_pipelines[idx].init_state = VK_PIPE_STATE_READY;
    }
  }

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = handle;
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);

rpso_oom:
  for (size_t vi = 0; vi < tmp.num_variants; vi++) {
    if (tmp.variants[vi].pipeline) vkDestroyPipeline(w->device, tmp.variants[vi].pipeline, NULL);
    if (tmp.variants[vi].vtx_spec_shader) {
      vkDestroyShaderModule(w->device, tmp.variants[vi].vtx_spec_shader, NULL);
    }
    if (tmp.variants[vi].frag_spec_shader) {
      vkDestroyShaderModule(w->device, tmp.variants[vi].frag_spec_shader, NULL);
    }
  }
  free(tmp.variants);
  free(tmp.linked_frag_spirv);
  free(tmp.vtx_consts);
  free(tmp.frag_consts);
  if (tmp.compat_render_pass) vkDestroyRenderPass(w->device, tmp.compat_render_pass, NULL);
  vkDestroyPipelineLayout(w->device, tmp.pipe_layout, NULL);
  vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[0], NULL);
  vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[1], NULL);
  if (tmp.spec_frag_shader) vkDestroyShaderModule(w->device, tmp.spec_frag_shader, NULL);
  if (tmp.frag_shader) vkDestroyShaderModule(w->device, tmp.frag_shader, NULL);
  if (tmp.vtx_shader) vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
  return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
}

bool handle_destroy_render_pipeline(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  vk_render_pipeline_t *rp = find_render_pipeline(w, req->handle, req->client_id);
  if (!rp) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown render pipeline handle", out_cap);
  destroy_render_pipeline_slot(w, rp);
  struct kmtl_resp_hdr resp = {0};
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool handle_create_library_source(worker_t *w, const struct kmtl_req_hdr *req,
                                  const uint8_t *in_payload, uint32_t in_len, uint32_t out_cap) {
  if (!has_client(w, req->client_id)) return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  if (w->max_libs_per_client > 0 && count_client_libraries(w, req->client_id) >= w->max_libs_per_client) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "library limit reached", out_cap);
  }
  if (in_len < sizeof(struct kmtl_compile_opts)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "truncated compile options", out_cap);
  }
  struct kmtl_compile_opts co;
  memcpy(&co, in_payload, sizeof(co));
  size_t pos = sizeof(co);
  if (co.source_len == 0 || co.source_len > in_len - pos || co.source_len > KMTL_MAX_LIB_SOURCE_BYTES ||
      co.num_macros > 1024 || !kmtl_valid_language_version(co.language_version)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "malformed or oversized compile options", out_cap);
  }
  if (w->total_lib_source_bytes > KMTL_MAX_TOTAL_LIB_SOURCE_BYTES - co.source_len) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "shader library source memory quota exhausted", out_cap);
  }
  if (memchr(in_payload + pos, 0, co.source_len) != NULL) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "embedded NUL byte in MSL source", out_cap);
  }

  char *src = malloc(co.source_len + 1);
  if (!src) return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
  memcpy(src, in_payload + pos, co.source_len);
  src[co.source_len] = '\0';
  pos += co.source_len;

  air2_msl_macro_t *macros = NULL;
  char **mkeys = NULL;
  char **mvals = NULL;
  size_t macro_bytes = 0u;
  if (co.num_macros > 0) {
    macros = calloc(co.num_macros, sizeof(*macros));
    mkeys = calloc(co.num_macros, sizeof(*mkeys));
    mvals = calloc(co.num_macros, sizeof(*mvals));
    if (!macros || !mkeys || !mvals) {
      free(src); free(macros); free(mkeys); free(mvals);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    for (uint32_t i = 0; i < co.num_macros; i++) {
      if (pos + sizeof(struct kmtl_macro_hdr) > in_len) goto bad_macros;
      struct kmtl_macro_hdr mh;
      memcpy(&mh, in_payload + pos, sizeof(mh));
      pos += sizeof(mh);
      if (mh.key_len == 0 || mh.key_len > 128 || mh.key_len > in_len - pos) goto bad_macros;
      if (memchr(in_payload + pos, 0, mh.key_len) || memchr(in_payload + pos, '\n', mh.key_len) ||
          memchr(in_payload + pos, '\r', mh.key_len))
        goto bad_macros;
      mkeys[i] = malloc(mh.key_len + 1);
      if (!mkeys[i]) goto bad_macros;
      memcpy(mkeys[i], in_payload + pos, mh.key_len);
      mkeys[i][mh.key_len] = '\0';
      pos += mh.key_len;
      if (mh.val_len > 4096 || mh.val_len > in_len - pos) goto bad_macros;
      if (mh.val_len > 0 && (memchr(in_payload + pos, 0, mh.val_len) ||
                             memchr(in_payload + pos, '\n', mh.val_len) ||
                             memchr(in_payload + pos, '\r', mh.val_len)))
        goto bad_macros;
      mvals[i] = malloc(mh.val_len + 1);
      if (!mvals[i]) goto bad_macros;
      if (mh.val_len > 0) memcpy(mvals[i], in_payload + pos, mh.val_len);
      mvals[i][mh.val_len] = '\0';
      pos += mh.val_len;
      macro_bytes += (size_t)mh.key_len + (size_t)mh.val_len;
      macros[i].key = mkeys[i];
      macros[i].key_len = mh.key_len;
      macros[i].val = mvals[i];
      macros[i].val_len = mh.val_len;
    }
  }
  if (pos != in_len) goto bad_macros;
  if (macro_bytes > KMTL_MAX_TOTAL_LIB_SOURCE_BYTES ||
      co.source_len > KMTL_MAX_TOTAL_LIB_SOURCE_BYTES - macro_bytes ||
      w->total_lib_source_bytes > KMTL_MAX_TOTAL_LIB_SOURCE_BYTES - (co.source_len + macro_bytes)) {
    goto bad_macros_nomem;
  }

  size_t idx = w->libraries_cap;
  for (size_t i = 0; i < w->libraries_cap; i++) {
    if (!w->libraries[i].active) { idx = i; break; }
  }
  if (idx == w->libraries_cap) {
    size_t ncap = 0u;
    vk_library_t *nl = (vk_library_t *)safe_grow_array(
        w->libraries, w->libraries_cap, 32u, sizeof(*nl), &ncap, true);
    if (!nl) goto bad_macros_nomem;
    w->libraries = nl;
    w->libraries_cap = ncap;
  }

  vk_lib_blob_t *blob = lib_blob_create(w, KMST_LIB_SOURCE, in_payload, in_len);
  if (!blob) goto bad_macros_nomem;

  uint64_t handle = 0u;
  if (!alloc_handle(w, false, &handle)) {
    lib_blob_release(w, blob);
    goto bad_macros_nomem;
  }
  vk_library_t *lib = &w->libraries[idx];
  memset(lib, 0, sizeof(*lib));
  lib->active = true;
  lib->handle = handle;
  lib->client_id = req->client_id;
  lib->source = src;
  lib->source_len = co.source_len;
  lib->macros = macros;
  lib->macro_keys = mkeys;
  lib->macro_vals = mvals;
  lib->num_macros = co.num_macros;
  lib->macro_bytes = macro_bytes;
  lib->blob = blob;
  w->total_lib_source_bytes += co.source_len + macro_bytes;

  size_t max_names = (out_cap < KMTL_MAX_OUT_PAYLOAD) ? (size_t)out_cap : (size_t)KMTL_MAX_OUT_PAYLOAD;
  char *names_buf = NULL;
  size_t names_len = 0;
  char perr[512] = {0};
  if (kido_air2_available()) {
    /* Inspect MSL strictly inside the isolated --air-sandbox subprocess. */
    (void)inspect_msl_names_sandboxed(w, src, co.source_len, w->has_graphics, &names_buf, &names_len,
                                      max_names, perr, sizeof(perr));
  }

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = handle;
  bool ok = send_resp(w->sock_fd, resp, names_buf, (uint32_t)names_len, out_cap);
  free(names_buf);
  return ok;

bad_macros_nomem:
  free(src);
  if (mkeys) { for (uint32_t i = 0; i < co.num_macros; i++) free(mkeys[i]); }
  if (mvals) { for (uint32_t i = 0; i < co.num_macros; i++) free(mvals[i]); }
  free(mkeys); free(mvals); free(macros);
  return send_err(w->sock_fd, KMTL_ERR_NOMEM, "shader library source memory quota exhausted", out_cap);

bad_macros:
  free(src);
  if (mkeys) { for (uint32_t i = 0; i < co.num_macros; i++) free(mkeys[i]); }
  if (mvals) { for (uint32_t i = 0; i < co.num_macros; i++) free(mvals[i]); }
  free(mkeys); free(mvals); free(macros);
  return send_err(w->sock_fd, KMTL_ERR_INVAL, "malformed compile macros", out_cap);
}

bool handle_create_library_data(worker_t *w, const struct kmtl_req_hdr *req,
                                const uint8_t *in_payload, uint32_t in_len, uint32_t out_cap) {
  if (!kido_air2_available()) {
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "Vulkan backend missing libair2 support", out_cap);
  }
  if (!has_client(w, req->client_id)) return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  if (w->max_libs_per_client > 0 && count_client_libraries(w, req->client_id) >= w->max_libs_per_client) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "library limit reached", out_cap);
  }
  if (!in_payload || in_len == 0 || in_len > KIDO_METALLIB_MAX_BYTES) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "metallib payload empty or oversized", out_cap);
  }
  if (in_len > KMTL_MAX_TOTAL_LIB_BINARY_BYTES ||
      w->total_lib_binary_bytes > KMTL_MAX_TOTAL_LIB_BINARY_BYTES - in_len) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "binary library memory quota exhausted", out_cap);
  }
  size_t max_names = (out_cap < KMTL_MAX_OUT_PAYLOAD) ? (size_t)out_cap : (size_t)KMTL_MAX_OUT_PAYLOAD;
  char *names_buf = NULL;
  size_t names_len = 0;
  kido_air2_fn_table_t fn_table;
  memset(&fn_table, 0, sizeof(fn_table));
  bool lib_cached = false;
  uint64_t sb_slot_gen = 0ULL;
  uint32_t sb_slot_cid = 0u;
  uint64_t sb_lib_id = ++w->next_sb_lib_id;
  if (sb_lib_id == 0ULL) sb_lib_id = ++w->next_sb_lib_id;
  char perr[512] = {0};
  if (!inspect_metallib_index_sandboxed(w, in_payload, in_len, sb_lib_id, w->has_graphics,
                                        max_names, &fn_table, &names_buf, &names_len,
                                        &lib_cached, &sb_slot_gen, &sb_slot_cid,
                                        perr, sizeof(perr))) {
    return send_err(w->sock_fd, KMTL_ERR_COMPILE, perr, out_cap);
  }

  size_t idx = w->libraries_cap;
  for (size_t i = 0; i < w->libraries_cap; i++) {
    if (!w->libraries[i].active) { idx = i; break; }
  }
  if (idx == w->libraries_cap) {
    size_t ncap = 0u;
    vk_library_t *nl = (vk_library_t *)safe_grow_array(
        w->libraries, w->libraries_cap, 32u, sizeof(*nl), &ncap, true);
    if (!nl) {
      kido_air2_fn_table_free(&fn_table);
      free(names_buf);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    w->libraries = nl;
    w->libraries_cap = ncap;
  }

  vk_lib_blob_t *blob = lib_blob_create(w, KMST_LIB_DATA, in_payload, in_len);
  if (!blob) {
    kido_air2_fn_table_free(&fn_table);
    free(names_buf);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "binary library memory quota exhausted", out_cap);
  }
  blob->fn_table = fn_table;
  blob->has_fn_table = true;
  blob->sb_lib_id = sb_lib_id;
  if (lib_cached) {
    blob->sb_cached_slot_gen = sb_slot_gen;
    blob->sb_cached_client_id = sb_slot_cid;
  }
  uint64_t handle = 0u;
  if (!alloc_handle(w, false, &handle)) {
    lib_blob_release(w, blob);
    free(names_buf);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "library handle space exhausted", out_cap);
  }
  vk_library_t *lib = &w->libraries[idx];
  memset(lib, 0, sizeof(*lib));
  lib->active = true;
  lib->handle = handle;
  lib->client_id = req->client_id;
  lib->is_binary = true;
  lib->binary = blob->payload;
  lib->binary_len = blob->payload_len;
  lib->blob = blob;

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = handle;
  bool ok = send_resp(w->sock_fd, resp, names_buf, (uint32_t)names_len, out_cap);
  free(names_buf);
  return ok;
}

bool handle_destroy_library(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  vk_library_t *l = find_library(w, req->handle, req->client_id);
  if (!l) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown library handle", out_cap);
  destroy_library_slot(w, l);
  struct kmtl_resp_hdr resp = {0};
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool lib_blob_resolve_fn_type(worker_t *w,
                              vk_lib_blob_t *blob,
                              const char *fn_name,
                              uint32_t *out_mtl_fn_type,
                              char *err_buf,
                              size_t err_cap) {
  if (out_mtl_fn_type) *out_mtl_fn_type = KMTL_FN_TYPE_UNKNOWN;
  if (!w || !blob || blob->kind != KMST_LIB_DATA || !blob->payload || blob->payload_len == 0u ||
      !fn_name || fn_name[0] == '\0') {
    return false;
  }
  if (!blob->has_fn_table) {
    if (blob->sb_lib_id == 0ULL) {
      blob->sb_lib_id = ++w->next_sb_lib_id;
      if (blob->sb_lib_id == 0ULL) blob->sb_lib_id = ++w->next_sb_lib_id;
    }
    bool cached = false;
    uint64_t sgen = 0ULL;
    uint32_t scid = 0u;
    if (inspect_metallib_index_sandboxed(w, blob->payload, blob->payload_len, blob->sb_lib_id,
                                         w->has_graphics, 0u, &blob->fn_table, NULL, NULL,
                                         &cached, &sgen, &scid, err_buf, err_cap)) {
      blob->has_fn_table = true;
      if (cached) {
        blob->sb_cached_slot_gen = sgen;
        blob->sb_cached_client_id = scid;
      }
    }
  }
  if (blob->has_fn_table) {
    uint32_t ft = KMTL_FN_TYPE_UNKNOWN;
    if (kido_air2_fn_table_find(&blob->fn_table, fn_name, &ft)) {
      if (out_mtl_fn_type) *out_mtl_fn_type = ft;
      return ft != KMTL_FN_TYPE_UNKNOWN;
    }
    if (blob->fn_table.complete) {
      return false;
    }
  }
  return find_metallib_fn_type_sandboxed(w, blob->payload, blob->payload_len, fn_name,
                                         out_mtl_fn_type, err_buf, err_cap);
}

bool compile_metallib_cached_and_reflect_blob(worker_t *w,
                                              vk_lib_blob_t *blob,
                                              const uint8_t *mlib,
                                              size_t mlib_len,
                                              const char *fn_name,
                                              uint32_t hint_fn_type,
                                              const vk_func_const_t *consts,
                                              uint32_t num_consts,
                                              const air2_target_caps_t *caps,
                                              kido_air2_spirv_t *out_ar,
                                              kido_spv_info_t *out_spv_info,
                                              bool *out_cache_hit,
                                              char *err_buf,
                                              size_t err_cap) {
  if (!w || !mlib || mlib_len == 0u || !fn_name || !caps || !out_ar || !out_spv_info ||
      num_consts > 256u || (num_consts > 0u && !consts)) {
    return false;
  }
  memset(out_ar, 0, sizeof(*out_ar));
  memset(out_spv_info, 0, sizeof(*out_spv_info));
  if (out_cache_hit) *out_cache_hit = false;

  air2_func_const_t air_fcs[256];
  for (uint32_t i = 0u; i < num_consts; i++) {
    if (!kido_air2_convert_func_const(consts[i].index, consts[i].data_type, consts[i].value,
                                      consts[i].value_len, &air_fcs[i])) {
      snprintf(err_buf, err_cap,
               "unsupported Metal function constant type %u at index %u for binary metallib",
               consts[i].data_type, consts[i].index);
      return false;
    }
  }

  static const uint8_t kVkExtraTag[] = "KVK-SPV-V1";
  kmtl_air2_cache_key_desc_t air_key;
  memset(&air_key, 0, sizeof(air_key));
  if (w->air_cache.enabled) {
    air_key.struct_size = (uint32_t)sizeof(air_key);
    air_key.abi_version = KMTL_AIR_CACHE_ABI_VERSION;
    air_key.input_format = AIR2_INPUT_METALLIB;
    air_key.target_format = AIR2_TARGET_SPIRV;
    air_key.input = mlib;
    air_key.input_len = mlib_len;
    air_key.entry_point = fn_name;
    air_key.caps = caps;
    air_key.fc = (num_consts > 0u) ? air_fcs : NULL;
    air_key.num_fc = num_consts;
    air_key.quirk_flags = w->air2_quirk_flags;
    air_key.extra_opts = kVkExtraTag;
    air_key.extra_opts_len = sizeof(kVkExtraTag) - 1u;
    if (blob) {
      if (!blob->has_air_cache_digest &&
          kmtl_core_air_cache_hash_input(&w->air_cache, mlib, mlib_len, blob->air_cache_digest)) {
        blob->has_air_cache_digest = true;
      }
      if (blob->has_air_cache_digest) {
        memcpy(air_key.input_digest, blob->air_cache_digest, sizeof(air_key.input_digest));
        air_key.has_input_digest = true;
      }
    }

    uint8_t *cached_spv = NULL;
    size_t cached_len = 0u;
    uint32_t cached_bmask = 0u, cached_rmask = 0u;
    kmtl_air2_graphics_info_t cached_gi;
    bool has_cached_gi = false;
    if (kmtl_core_air_cache_lookup(&w->air_cache, &air_key, &cached_spv, &cached_len,
                                   &cached_bmask, &cached_rmask, NULL, NULL, 0u, &cached_gi,
                                   &has_cached_gi)) {
      kido_spv_info_t probe_info;
      memset(&probe_info, 0, sizeof(probe_info));
      bool hit_ok = has_cached_gi && cached_len >= 20u &&
                    cached_len <= KIDO_AIR2_MAX_SPIRV_BYTES &&
                    (cached_bmask & ~KMTL_VALID_BUF_SLOT_MASK) == 0u &&
                    kido_spirv_reflect((const uint32_t *)cached_spv, cached_len, &probe_info) &&
                    probe_info.mtl_fn_type != KMTL_FN_TYPE_UNKNOWN;
      if (hit_ok && (!w->has_graphics && probe_info.mtl_fn_type != KMTL_FN_TYPE_KERNEL)) {
        hit_ok = false;
      }
      if (hit_ok && probe_info.uses_ray_query && !w->has_raytracing) {
        hit_ok = false;
      }
      if (hit_ok && cached_gi.immediate_size > 0u) {
        uint32_t set_idx = (probe_info.mtl_fn_type == KMTL_FN_TYPE_FRAGMENT) ? 1u : 0u;
        uint32_t merged_bmask = cached_bmask | probe_info.buf_mask[set_idx];
        if (!probe_info.has_push_constants ||
            probe_info.mtl_fn_type == KMTL_FN_TYPE_FRAGMENT ||
            cached_gi.immediate_slot >= KMTL_MAX_BUFFER_SLOTS ||
            cached_gi.immediate_size < 4u ||
            cached_gi.immediate_size > w->max_immediate_bytes ||
            cached_gi.immediate_size > w->props.limits.maxPushConstantsSize ||
            (cached_gi.immediate_size & 3u) != 0u ||
            (merged_bmask & (1u << cached_gi.immediate_slot)) != 0u) {
          hit_ok = false;
        }
      }
      if (hit_ok) {
        out_ar->words = (uint32_t *)cached_spv;
        out_ar->bytes = cached_len;
        out_ar->binding_mask = cached_bmask;
        out_ar->readonly_mask = cached_rmask & cached_bmask;
        out_ar->mtl_fn_type = kido_air2_fn_type_to_mtl(cached_gi.fn_type);
        out_ar->immediate_slot = cached_gi.immediate_slot;
        out_ar->immediate_size = cached_gi.immediate_size;
        out_ar->accel_struct_mask = cached_gi.accel_struct_mask;
        *out_spv_info = probe_info;
        if (out_cache_hit) *out_cache_hit = true;
        return true;
      }
      free(cached_spv);
    }
  }

  if (!compile_metallib_sandboxed_with_fc_blob(w, blob, mlib, mlib_len, fn_name,
                                               (num_consts > 0u) ? air_fcs : NULL, num_consts,
                                               caps, out_ar, err_buf, err_cap)) {
    return false;
  }
  bool uses_dp = (out_ar->words && out_ar->bytes >= 20u) &&
                 kido_vk_spv_uses_draw_params(out_ar->words, out_ar->bytes);
  if (uses_dp && w->has_shader_draw_parameters) {
    (void)worker_normalize_spv_draw_params(w, &out_ar->words, &out_ar->bytes, NULL, NULL);
  }
  if (!out_ar->words || out_ar->bytes < 20u ||
      !kido_spirv_reflect(out_ar->words, out_ar->bytes, out_spv_info) ||
      out_spv_info->mtl_fn_type == KMTL_FN_TYPE_UNKNOWN) {
    free(out_ar->words);
    memset(out_ar, 0, sizeof(*out_ar));
    snprintf(err_buf, err_cap, "SPIR-V validation or reflection failed");
    return false;
  }
  if (w->air_cache.enabled && !(uses_dp && !w->has_shader_draw_parameters)) {
    kmtl_air2_graphics_info_t store_gi;
    memset(&store_gi, 0, sizeof(store_gi));
    store_gi.struct_size = (uint32_t)sizeof(store_gi);
    store_gi.abi_version = KMTL_AIR_CACHE_ABI_VERSION;
    uint32_t eff_ft = (out_spv_info->mtl_fn_type != KMTL_FN_TYPE_UNKNOWN)
                          ? out_spv_info->mtl_fn_type
                          : ((out_ar->mtl_fn_type != KMTL_FN_TYPE_UNKNOWN) ? out_ar->mtl_fn_type
                                                                           : hint_fn_type);
    store_gi.fn_type = (eff_ft == KMTL_FN_TYPE_VERTEX)     ? AIR2_FN_VERTEX
                       : (eff_ft == KMTL_FN_TYPE_FRAGMENT) ? AIR2_FN_FRAGMENT
                                                           : AIR2_FN_COMPUTE;
    store_gi.immediate_slot = out_ar->immediate_slot;
    store_gi.immediate_size = out_ar->immediate_size;
    store_gi.accel_struct_mask = out_ar->accel_struct_mask;
    (void)kmtl_core_air_cache_store(&w->air_cache, &air_key, (const uint8_t *)out_ar->words,
                                    out_ar->bytes, AIR2_TARGET_SPIRV, out_ar->binding_mask,
                                    out_ar->readonly_mask, NULL, "main", &store_gi, NULL, 0u,
                                    false);
  }
  return true;
}

bool compile_metallib_cached_and_reflect(worker_t *w,
                                         const uint8_t *mlib,
                                         size_t mlib_len,
                                         const char *fn_name,
                                         uint32_t hint_fn_type,
                                         const vk_func_const_t *consts,
                                         uint32_t num_consts,
                                         const air2_target_caps_t *caps,
                                         kido_air2_spirv_t *out_ar,
                                         kido_spv_info_t *out_spv_info,
                                         bool *out_cache_hit,
                                         char *err_buf,
                                         size_t err_cap) {
  return compile_metallib_cached_and_reflect_blob(w, NULL, mlib, mlib_len, fn_name, hint_fn_type,
                                                  consts, num_consts, caps, out_ar, out_spv_info,
                                                  out_cache_hit, err_buf, err_cap);
}

bool handle_create_function(worker_t *w, const struct kmtl_req_hdr *req,
                            const uint8_t *in_payload, uint32_t in_len, uint32_t out_cap) {
  vk_library_t *lib = find_library(w, req->handle, req->client_id);
  if (!has_client(w, req->client_id) || !lib) {
    return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown library handle", out_cap);
  }
  if (w->max_fns_per_client > 0 && count_client_functions(w, req->client_id) >= w->max_fns_per_client) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "function limit reached", out_cap);
  }
  if (in_len < sizeof(struct kmtl_function_req)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "truncated function request", out_cap);
  }
  struct kmtl_function_req fr;
  memcpy(&fr, in_payload, sizeof(fr));
  size_t pos = sizeof(fr);
  if (fr.name_len == 0 || fr.name_len > KMTL_MAX_FN_NAME_LEN || fr.name_len > in_len - pos || fr.num_constants > 256 ||
      memchr(in_payload + pos, 0, fr.name_len) != NULL) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "malformed function request", out_cap);
  }
  char fn_name[KMTL_MAX_FN_NAME_LEN + 1u];
  memcpy(fn_name, in_payload + pos, fr.name_len);
  fn_name[fr.name_len] = '\0';
  pos = (size_t)align_up(pos + fr.name_len, 8);
  if (pos > in_len) return send_err(w->sock_fd, KMTL_ERR_INVAL, "truncated function request", out_cap);

  vk_func_const_t *consts = NULL;
  if (fr.num_constants > 0) {
    consts = calloc(fr.num_constants, sizeof(*consts));
    if (!consts) return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    for (uint32_t i = 0; i < fr.num_constants; i++) {
      if (pos + sizeof(struct kmtl_func_const) > in_len) {
        free(consts);
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "truncated function constant", out_cap);
      }
      struct kmtl_func_const fc;
      memcpy(&fc, in_payload + pos, sizeof(fc));
      pos += sizeof(fc);
      uint32_t exp_len = kmtl_func_const_size(fc.data_type);
      uint64_t pad_len = align_up(fc.value_len, 8);
      if (exp_len == 0 || exp_len > 64 || fc.value_len < exp_len || pad_len > in_len - pos ||
          fc.index > 65535u) {
        free(consts);
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid function constant", out_cap);
      }
      for (uint32_t j = 0; j < i; j++) {
        if (consts[j].index == fc.index) {
          free(consts);
          return send_err(w->sock_fd, KMTL_ERR_INVAL, "duplicate function constant index", out_cap);
        }
      }
      consts[i].index = fc.index;
      consts[i].data_type = fc.data_type;
      consts[i].value_len = exp_len;
      memcpy(consts[i].value, in_payload + pos, exp_len);
      pos += (size_t)pad_len;
    }
  }
  if (pos != in_len) {
    free(consts);
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "trailing bytes in function request", out_cap);
  }

  uint32_t *spirv = NULL;
  size_t spirv_bytes = 0;
  uint32_t binding_mask = 0;
  uint32_t readonly_mask = 0;
  uint32_t immediate_slot = 0;
  uint32_t immediate_size = 0;
  uint32_t fn_type = KMTL_FN_TYPE_KERNEL;
  kido_spv_info_t spv_info;
  memset(&spv_info, 0, sizeof(spv_info));
  bool have_spv_info = false;
  bool air_cache_hit = false;
  char err[1024] = {0};

  if (lib->is_binary) {
    if (!kido_air2_available()) {
      free(consts);
      return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "binary metallib requires libair2", out_cap);
    }
    uint32_t lib_fn_type = KMTL_FN_TYPE_UNKNOWN;
    if (lib_blob_resolve_fn_type(w, lib->blob, fn_name, &lib_fn_type, err, sizeof(err))) {
      if (!w->has_graphics && lib_fn_type != KMTL_FN_TYPE_KERNEL) {
        free(consts);
        return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics functions disabled on compute-only worker", out_cap);
      }
      fn_type = lib_fn_type;
    } else if (lib->blob && lib->blob->has_fn_table && lib->blob->fn_table.complete &&
               !kido_air2_fn_table_find(&lib->blob->fn_table, fn_name, NULL)) {
      free(consts);
      return send_err(w->sock_fd, KMTL_ERR_COMPILE, "function not found in metallib archive", out_cap);
    }
    air2_target_caps_t caps;
    if (!build_worker_air2_caps_for_stage(w, lib_fn_type, &caps)) {
      free(consts);
      return send_err(w->sock_fd, KMTL_ERR_COMPILE, "failed to initialize air2 target capabilities", out_cap);
    }
    kido_air2_spirv_t ar = {0};
    if (!compile_metallib_cached_and_reflect_blob(w, lib->blob, lib->binary, lib->binary_len,
                                                  fn_name, fn_type, consts, fr.num_constants,
                                                  &caps, &ar, &spv_info, &air_cache_hit,
                                                  err, sizeof(err))) {
      fprintf(stderr, "kido-vk-worker: AIR compile error for %s: %.512s\n", fn_name, err);
      free(consts);
      return send_err(w->sock_fd, KMTL_ERR_COMPILE, err, out_cap);
    }
    have_spv_info = true;
    spirv = ar.words;
    spirv_bytes = ar.bytes;
    binding_mask = ar.binding_mask;
    readonly_mask = ar.readonly_mask;
    immediate_slot = ar.immediate_slot;
    immediate_size = ar.immediate_size;
    if (ar.mtl_fn_type != KMTL_FN_TYPE_UNKNOWN) fn_type = ar.mtl_fn_type;
  } else {
    if (!kido_air2_available()) {
      free(consts);
      return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "MSL compilation requires libair2", out_cap);
    }
    air2_target_caps_t caps;
    if (!build_worker_air2_caps(w, &caps)) {
      free(consts);
      return send_err(w->sock_fd, KMTL_ERR_COMPILE, "failed to initialize air2 target capabilities", out_cap);
    }
    kido_air2_glsl_t tr;
    if (!compile_msl_glsl_sandboxed(w, lib->source, lib->source_len, lib->macros,
                                    lib->num_macros, fn_name, w->has_graphics, &caps, &tr, err,
                                    sizeof(err))) {
      free(consts);
      int32_t code = (strstr(err, "disabled on compute-only") != NULL) ? KMTL_ERR_UNSUPP : KMTL_ERR_COMPILE;
      return send_err(w->sock_fd, code, err, out_cap);
    }
    fn_type = tr.mtl_fn_type ? tr.mtl_fn_type : KMTL_FN_TYPE_KERNEL;
    if (!compile_glsl_to_spirv(w->glslang_path, tr.glsl, tr.bytes, fn_type, w->compile_timeout_ms,
                               &spirv, &spirv_bytes, err, sizeof(err))) {
      fprintf(stderr, "kido-vk-worker: GLSL compile error for %s: %.512s\n", fn_name, err);
      if (getenv("KIDO_VK_DEBUG_SHADER") != NULL) {
        fprintf(stderr, "--- GLSL ---\n%.4096s\n", tr.glsl);
      }
      kido_air2_glsl_free(&tr);
      free(consts);
      return send_err(w->sock_fd, KMTL_ERR_COMPILE, err, out_cap);
    }
    binding_mask = tr.binding_mask;
    readonly_mask = tr.readonly_mask;
    kido_air2_glsl_free(&tr);
  }

  {
    int32_t dp_err = KMTL_OK;
    const char *dp_msg = NULL;
    if (!worker_normalize_spv_draw_params(w, &spirv, &spirv_bytes, &dp_err, &dp_msg)) {
      free(spirv);
      free(consts);
      return send_err(w->sock_fd, dp_err, dp_msg ? dp_msg : "DrawParameters unsupported", out_cap);
    }
  }

  if (!have_spv_info && !kido_spirv_reflect(spirv, spirv_bytes, &spv_info)) {
    free(spirv);
    free(consts);
    return send_err(w->sock_fd, KMTL_ERR_COMPILE, "SPIR-V validation or reflection failed", out_cap);
  }
  if (!air_cache_hit) {
    worker_note_air2_compile(w, lib->is_binary, spirv, spirv_bytes);
  }
  fn_type = spv_info.mtl_fn_type;
  uint32_t set_idx = (fn_type == KMTL_FN_TYPE_FRAGMENT) ? 1u : 0u;
  uint32_t orig_bmask = binding_mask;
  binding_mask |= spv_info.buf_mask[set_idx];
  if ((binding_mask & ~KMTL_VALID_BUF_SLOT_MASK) != 0u) {
    free(spirv);
    free(consts);
    return send_err(w->sock_fd, KMTL_ERR_COMPILE, "shader uses unsupported buffer binding slot >= 31", out_cap);
  }
  readonly_mask = ((orig_bmask == 0u && readonly_mask == 0u)
                       ? spv_info.buf_readonly_mask[set_idx]
                       : (readonly_mask & spv_info.buf_readonly_mask[set_idx])) &
                  binding_mask;
  if (!w->has_graphics && fn_type != KMTL_FN_TYPE_KERNEL) {
    free(spirv);
    free(consts);
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics functions disabled on compute-only worker", out_cap);
  }
  if (spv_info.uses_ray_query && !w->has_raytracing) {
    free(spirv);
    free(consts);
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "ray query shaders unsupported on this GPU", out_cap);
  }
  if (immediate_size > 0u &&
      (!spv_info.has_push_constants || fn_type == KMTL_FN_TYPE_FRAGMENT ||
       immediate_slot >= KMTL_MAX_BUFFER_SLOTS || immediate_size < 4u ||
       immediate_size > w->max_immediate_bytes ||
       immediate_size > w->props.limits.maxPushConstantsSize ||
       (immediate_size & 3u) != 0u || (binding_mask & (1u << immediate_slot)) != 0u)) {
    free(spirv);
    free(consts);
    return send_err(w->sock_fd, KMTL_ERR_COMPILE,
                    "compiled shader has invalid immediate push constant layout", out_cap);
  }

  vk_fn_spec_t *spec = fn_spec_create(w, lib->blob, NULL, fn_name, in_payload, in_len, fn_type,
                                      lib->is_binary, binding_mask, readonly_mask,
                                      immediate_slot, immediate_size, spirv, spirv_bytes);
  free(spirv);
  if (!spec) {
    free(consts);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "compiled function SPIR-V memory quota exhausted", out_cap);
  }

  size_t idx = w->functions_cap;
  for (size_t i = 0; i < w->functions_cap; i++) {
    if (!w->functions[i].active) { idx = i; break; }
  }
  if (idx == w->functions_cap) {
    size_t ncap = 0u;
    vk_function_t *nf = (vk_function_t *)safe_grow_array(
        w->functions, w->functions_cap, 64u, sizeof(*nf), &ncap, true);
    if (!nf) {
      fn_spec_release(w, spec);
      free(consts);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    w->functions = nf;
    w->functions_cap = ncap;
  }

  uint64_t handle = 0u;
  if (!alloc_handle(w, false, &handle)) {
    fn_spec_release(w, spec);
    free(consts);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "function handle space exhausted", out_cap);
  }
  vk_function_t *fn = &w->functions[idx];
  memset(fn, 0, sizeof(*fn));
  fn->active = true;
  fn->handle = handle;
  fn->client_id = req->client_id;
  fn->fn_type = fn_type;
  snprintf(fn->name, sizeof(fn->name), "%s", fn_name);
  fn->spirv = spec->spirv;
  fn->spirv_bytes = spec->spirv_bytes;
  fn->binding_mask = binding_mask;
  fn->readonly_mask = readonly_mask;
  fn->immediate_slot = immediate_slot;
  fn->immediate_size = immediate_size;
  fn->spv_info = spv_info;
  fn->consts = consts;
  fn->num_consts = fr.num_constants;
  fn->is_binary = lib->is_binary;
  fn->spec = spec;

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = handle;
  resp.arg0 = (uint64_t)fn_type;
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool handle_destroy_function(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  vk_function_t *f = find_function(w, req->handle, req->client_id);
  if (!f) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown function handle", out_cap);
  destroy_function_slot(w, f);
  struct kmtl_resp_hdr resp = {0};
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool handle_create_compute_pipeline(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  vk_function_t *fn = find_function(w, req->handle, req->client_id);
  if (!has_client(w, req->client_id) || !fn) {
    return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown function handle", out_cap);
  }
  if (fn->fn_type != KMTL_FN_TYPE_KERNEL) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "compute pipeline requires a kernel function", out_cap);
  }
  if (!poll_retire_completed(w)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
    return false;
  }
  if (w->max_psos_per_client > 0) {
    if (count_client_pipelines(w, req->client_id) >= w->max_psos_per_client && w->slots_in_flight > 0) {
      if (!drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
    }
    if (count_client_pipelines(w, req->client_id) >= w->max_psos_per_client) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "pipeline limit reached", out_cap);
    }
  }
  uint32_t dev_max_tg = w->props.limits.maxComputeWorkGroupInvocations;
  if (req->arg0 > dev_max_tg) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "maxTotalThreadsPerThreadgroup exceeds device limit", out_cap);
  }
  uint32_t max_tg = req->arg0 ? (uint32_t)req->arg0 : dev_max_tg;

  bool needs_storage_fmt_spec = stage_needs_storage_fmt_spec(w, &fn->spv_info, 0u);
  VkShaderModule shader = VK_NULL_HANDLE;
  if (!needs_storage_fmt_spec) {
    VkShaderModuleCreateInfo smci = {
        .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
        .codeSize = fn->spirv_bytes,
        .pCode = fn->spirv,
    };
    if (vkCreateShaderModule(w->device, &smci, NULL, &shader) != VK_SUCCESS) {
      return send_err(w->sock_fd, KMTL_ERR_COMPILE, "vkCreateShaderModule failed", out_cap);
    }
  }

  bool has_pc = (fn->immediate_size > 0u) || fn->spv_info.has_push_constants;
  uint32_t pcr_size = has_pc ? ((fn->immediate_size > 0u) ? fn->immediate_size : 128u) : 0u;
  if (has_pc && (pcr_size > w->props.limits.maxPushConstantsSize || (pcr_size & 3u) != 0u)) {
    vkDestroyShaderModule(w->device, shader, NULL);
    return send_err(w->sock_fd, KMTL_ERR_COMPILE,
                    "push constant range exceeds device maxPushConstantsSize", out_cap);
  }
  VkDescriptorSetLayout dsl = VK_NULL_HANDLE;
  VkPipelineLayout pl = VK_NULL_HANDLE;
  bool ds_is_push = false;
  if (!worker_acquire_comp_layout(w, fn->binding_mask, &fn->spv_info, pcr_size,
                                  &dsl, &pl, &ds_is_push)) {
    vkDestroyShaderModule(w->device, shader, NULL);
    return send_err(w->sock_fd, KMTL_ERR_COMPILE, "vkCreatePipelineLayout failed", out_cap);
  }

  vk_func_const_t *consts_copy = NULL;
  if (fn->num_consts > 0) {
    consts_copy = malloc(fn->num_consts * sizeof(*consts_copy));
    if (!consts_copy) {
      worker_release_comp_layout(w, dsl, pl);
      vkDestroyShaderModule(w->device, shader, NULL);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    memcpy(consts_copy, fn->consts, fn->num_consts * sizeof(*consts_copy));
  }

  size_t idx = w->pipelines_cap;
  for (size_t i = 0; i < w->pipelines_cap; i++) {
    if (!w->pipelines[i].active) { idx = i; break; }
  }
  if (idx == w->pipelines_cap) {
    size_t ncap = 0u;
    vk_pipeline_t *np = (vk_pipeline_t *)safe_grow_array(
        w->pipelines, w->pipelines_cap, 64u, sizeof(*np), &ncap, true);
    if (!np) {
      free(consts_copy);
      worker_release_comp_layout(w, dsl, pl);
      vkDestroyShaderModule(w->device, shader, NULL);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    w->pipelines = np;
    w->pipelines_cap = ncap;
  }

  uint64_t handle = 0u;
  if ((fn->spec && fn->spec->ref_count == UINT32_MAX) || !alloc_handle(w, false, &handle)) {
    free(consts_copy);
    worker_release_comp_layout(w, dsl, pl);
    vkDestroyShaderModule(w->device, shader, NULL);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "pipeline handle or refcount limit reached", out_cap);
  }
  vk_pipeline_t *p = &w->pipelines[idx];
  memset(p, 0, sizeof(*p));
  p->active = true;
  p->pending_destroy = false;
  p->needs_storage_fmt_spec = needs_storage_fmt_spec;
  p->ds_is_push = ds_is_push;
  if (fn->spirv && fn->spirv_bytes >= 20u &&
      kido_vk_tg_spec_inspect(fn->spirv, fn->spirv_bytes, &p->tg_plan)) {
    p->has_tg_spec = (p->tg_plan.num_vars > 0u);
  }
  p->inflight_refs = 0;
  p->async_compile_refs = 0;
  p->handle = handle;
  p->internal_id = ++w->next_pso_internal_id;
  if (p->internal_id == 0ULL) p->internal_id = ++w->next_pso_internal_id;
  p->client_id = req->client_id;
  p->shader = shader;
  p->ds_layout = dsl;
  p->pipe_layout = pl;
  p->binding_mask = fn->binding_mask;
  p->readonly_mask = fn->readonly_mask;
  p->immediate_slot = fn->immediate_slot;
  p->immediate_size = fn->immediate_size;
  p->has_push_constants = has_pc;
  p->spv_info = fn->spv_info;
  p->spv_writable_buf_mask = kido_spv_compute_writable_buf_mask(&p->spv_info);
  p->spv_ubo_buf_mask = kido_spv_compute_ubo_buf_mask(&p->spv_info);
  p->max_tg = max_tg;
  p->pso_flags = req->arg1;
  p->is_binary = fn->is_binary;
  p->consts = consts_copy;
  p->num_consts = fn->num_consts;
  p->fn_spec = fn_spec_retain(fn->spec);

  uint32_t eff_sg = (fn->is_binary && w->subgroup_size != 32u) ? 32u : w->subgroup_size;
  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = handle;
  resp.arg0 = ((uint64_t)max_tg & 0xFFFFFFFFULL) | (((uint64_t)eff_sg & 0xFFFFFFFFULL) << 32);
  resp.arg1 = 0;
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool handle_destroy_pipeline(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  vk_pipeline_t *p = find_pipeline(w, req->handle, req->client_id);
  if (!p) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown pipeline handle", out_cap);
  destroy_pipeline_slot(w, p);
  struct kmtl_resp_hdr resp = {0};
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

