/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_checkpoint_internal.h"

static bool ckpt_upload_subimg_chunked(worker_t *w,
                                       vk_image_backing_t *bk,
                                       uint32_t mtl_tex_type,
                                       uint32_t slice,
                                       uint32_t mip,
                                       const ckpt_subimg_t *si,
                                       const uint8_t *raw,
                                       int raw_fd,
                                       uint64_t raw_fd_off,
                                       bool *out_gpu_fatal) {
  uint32_t abs_slice = (mtl_tex_type == 7u) ? 0u : slice;
  VkBuffer xfer_buf = w->xfer_staging_buf;
  VkDeviceMemory xfer_mem = VK_NULL_HANDLE;
  uint8_t *xfer_ptr = w->xfer_staging_ptr;
  uint64_t slab_bytes = w->slot_staging_bytes;
  bool owned_tmp = false;
  bool gpu_fatal = false;
  bool expand_a8 = bk->pixfmt.is_a8_swizzle;

  uint64_t stage_bpr = si->bpr;
  uint64_t stage_bpi = si->bpi;
  uint64_t stage_total = si->total_bytes;
  if (expand_a8) {
    if (si->total_bytes > UINT64_MAX / 4ULL || si->bpi > UINT64_MAX / 4ULL ||
        si->bpr > UINT64_MAX / 4ULL) {
      return false;
    }
    stage_bpr = si->bpr * 4ULL;
    stage_bpi = si->bpi * 4ULL;
    stage_total = si->total_bytes * 4ULL;
  }

  if (stage_bpr > slab_bytes) {
    uint64_t row_alloc = align_up(stage_bpr, 4096u);
    void *mapped = NULL;
    if (row_alloc == 0 || !alloc_host_visible_vk_buffer(w, row_alloc, &xfer_buf, &xfer_mem, &mapped)) {
      return false;
    }
    xfer_ptr = (uint8_t *)mapped;
    slab_bytes = row_alloc;
    owned_tmp = true;
  }

  bool is_zero_fill = (!raw && raw_fd < 0);
  if (is_zero_fill) {
    uint64_t zlen = (stage_total < slab_bytes) ? stage_total : slab_bytes;
    memset(xfer_ptr, 0, (size_t)zlen);
  }

  bool ok = true;
  uint64_t max_touched = 0ULL;
  #define LOAD_SLAB(SRC_OFF, WIRE_BYTES, STAGE_BYTES)                             \
    do {                                                                          \
      uint64_t cb_ = (WIRE_BYTES);                                                \
      uint64_t stg_ = (STAGE_BYTES);                                              \
      if (raw) {                                                                  \
        memcpy(xfer_ptr, raw + (SRC_OFF), (size_t)cb_);                           \
        if (expand_a8) {                                                          \
          kido_vk_a8_to_rgba8(xfer_ptr, xfer_ptr, (uint32_t)cb_);                 \
        }                                                                         \
        if (stg_ > max_touched) max_touched = stg_;                               \
      } else if (raw_fd >= 0) {                                                   \
        if (!pread_full(raw_fd, xfer_ptr, (size_t)cb_, raw_fd_off + (SRC_OFF))) { \
          ok = false;                                                             \
        } else {                                                                  \
          if (expand_a8) {                                                        \
            kido_vk_a8_to_rgba8(xfer_ptr, xfer_ptr, (uint32_t)cb_);               \
          }                                                                       \
          if (stg_ > max_touched) max_touched = stg_;                             \
        }                                                                         \
      }                                                                           \
    } while (0)

  if (stage_total <= slab_bytes) {
    LOAD_SLAB(0ULL, si->total_bytes, stage_total);
    if (ok) {
      ok = ckpt_tex_xfer_slab(w, bk, abs_slice, mip, si->vk_aspect, 0u, si->h, 0u, si->d, si->w, xfer_buf, true,
                              &gpu_fatal);
    }
  } else if (stage_bpi <= slab_bytes) {
    uint32_t max_z = (uint32_t)(slab_bytes / stage_bpi);
    if (max_z == 0) max_z = 1u;
    uint64_t src_off = 0ULL;
    for (uint32_t z = 0; z < si->d && ok; ) {
      uint32_t cz = si->d - z;
      if (cz > max_z) cz = max_z;
      uint64_t chunk_bytes = (uint64_t)cz * si->bpi;
      uint64_t stg_bytes = (uint64_t)cz * stage_bpi;
      LOAD_SLAB(src_off, chunk_bytes, stg_bytes);
      if (ok) {
        ok = ckpt_tex_xfer_slab(w, bk, abs_slice, mip, si->vk_aspect, 0u, si->h, z, cz, si->w, xfer_buf, true,
                                &gpu_fatal);
      }
      src_off += chunk_bytes;
      z += cz;
    }
  } else {
    uint64_t max_brows = slab_bytes / stage_bpr;
    if (max_brows == 0) max_brows = 1ULL;
    uint64_t src_off = 0ULL;
    for (uint32_t z = 0; z < si->d && ok; z++) {
      for (uint64_t brow = 0; brow < si->bh && ok; ) {
        uint64_t cb = si->bh - brow;
        if (cb > max_brows) cb = max_brows;
        uint32_t y_off = (uint32_t)(brow * si->block_h);
        uint64_t y_end = (brow + cb) * si->block_h;
        if (y_end > si->h) y_end = si->h;
        uint32_t y_ext = (uint32_t)(y_end - y_off);
        uint64_t chunk_bytes = cb * si->bpr;
        uint64_t stg_bytes = cb * stage_bpr;
        LOAD_SLAB(src_off, chunk_bytes, stg_bytes);
        if (ok) {
          ok = ckpt_tex_xfer_slab(w, bk, abs_slice, mip, si->vk_aspect, y_off, y_ext, z, 1u, si->w, xfer_buf, true,
                                  &gpu_fatal);
        }
        src_off += chunk_bytes;
        brow += cb;
      }
    }
  }
  #undef LOAD_SLAB

  if (gpu_fatal && out_gpu_fatal) *out_gpu_fatal = true;
  bool idle_ok = (!gpu_fatal && !w->aux_gpu_fault) || vkDeviceWaitIdle(w->device) == VK_SUCCESS;
  if (idle_ok) {
    if (owned_tmp) {
      memset(xfer_ptr, 0, (size_t)slab_bytes);
      vkUnmapMemory(w->device, xfer_mem);
      vkDestroyBuffer(w->device, xfer_buf, NULL);
      vkFreeMemory(w->device, xfer_mem, NULL);
    } else if (max_touched > 0ULL) {
      memset(xfer_ptr, 0, (size_t)max_touched);
    }
  }
  return ok;
}


typedef struct {
  uint64_t *keys;
  size_t cap;
  size_t count;
  uint64_t seed;
} rst_u64_set_t;


static void rst_u64_set_free(rst_u64_set_t *s) {
  free(s->keys);
  s->keys = NULL;
  s->cap = 0;
  s->count = 0;
  s->seed = 0;
}

static bool rst_u64_set_insert(rst_u64_set_t *s, uint64_t key) {
  /* Reject 0 and >= UINT64_MAX - 1 so max_handle + 1 never reaches UINT64_MAX. */
  if (key == 0ULL || key >= UINT64_MAX - 1ULL) return false;
  if (s->seed == 0ULL) s->seed = kido_vk_random_u64();
  if (s->cap == 0 || (s->count + 1u) * 2u > s->cap) {
    size_t ncap = s->cap ? s->cap * 2u : 128u;
    if (ncap < s->cap || ncap > SIZE_MAX / sizeof(uint64_t)) return false;
    uint64_t *nk = calloc(ncap, sizeof(*nk));
    if (!nk) return false;
    size_t nmask = ncap - 1u;
    for (size_t i = 0; i < s->cap; i++) {
      if (s->keys[i] == 0ULL) continue;
      size_t p = (size_t)rst_mix64(s->seed, s->keys[i]) & nmask;
      size_t probes = 0u;
      while (nk[p] != 0ULL) {
        if (++probes > RST_MAX_PROBE_LEN) { free(nk); return false; }
        p = (p + 1u) & nmask;
      }
      nk[p] = s->keys[i];
    }
    free(s->keys);
    s->keys = nk;
    s->cap = ncap;
  }
  size_t mask = s->cap - 1u;
  size_t pos = (size_t)rst_mix64(s->seed, key) & mask;
  size_t probes = 0u;
  while (s->keys[pos] != 0ULL) {
    if (s->keys[pos] == key) return false;
    if (++probes > RST_MAX_PROBE_LEN) return false;
    pos = (pos + 1u) & mask;
  }
  s->keys[pos] = key;
  s->count++;
  return true;
}


static bool rst_pair_map_inc_capped(rst_pair_map_t *m, uint64_t k0, uint64_t k1, uint64_t limit) {
  if (limit == 0ULL) return true;
  if (m->seed == 0ULL) m->seed = kido_vk_random_u64();
  if (m->cap == 0 || (m->count + 1u) * 2u > m->cap) {
    size_t ncap = m->cap ? m->cap * 2u : 64u;
    if (ncap < m->cap || ncap > SIZE_MAX / sizeof(rst_pair_slot_t)) return false;
    rst_pair_slot_t *ns = calloc(ncap, sizeof(*ns));
    if (!ns) return false;
    size_t nmask = ncap - 1u;
    for (size_t i = 0; i < m->cap; i++) {
      if (!m->slots[i].used) continue;
      size_t p = (size_t)rst_hash_pair(m->seed, m->slots[i].k0, m->slots[i].k1) & nmask;
      size_t probes = 0u;
      while (ns[p].used) {
        if (++probes > RST_MAX_PROBE_LEN) { free(ns); return false; }
        p = (p + 1u) & nmask;
      }
      ns[p] = m->slots[i];
    }
    free(m->slots);
    m->slots = ns;
    m->cap = ncap;
  }
  size_t mask = m->cap - 1u;
  size_t pos = (size_t)rst_hash_pair(m->seed, k0, k1) & mask;
  size_t probes = 0u;
  while (m->slots[pos].used) {
    if (m->slots[pos].k0 == k0 && m->slots[pos].k1 == k1) {
      if (m->slots[pos].val >= limit) return false;
      m->slots[pos].val++;
      return true;
    }
    if (++probes > RST_MAX_PROBE_LEN) return false;
    pos = (pos + 1u) & mask;
  }
  m->slots[pos] = (rst_pair_slot_t){.k0 = k0, .k1 = k1, .val = 1ULL, .used = true};
  m->count++;
  return true;
}


/* --- Worker-side KMST v1 Restore --- */

#define KMST_MAX_RESTORE_OBJS 65536u
#define KMST_MAX_RESTORE_TABLE 16384u
#define KMST_MAX_RESTORE_BYTES (512ULL << 20)

typedef struct {
  uint32_t type;
  uint32_t count;
  const uint8_t *data;
  uint8_t *owned_buf;
  int fd;
  uint64_t file_off;
  uint64_t len;
} rst_sec_t;

typedef struct {
  const uint8_t *base;
  int fd;
  uint64_t file_off;
  uint64_t len;
  uint64_t pos;
} rst_stream_rd_t;

static inline bool rst_sec_is_streamed(uint32_t type) {
  return type == KMST_SEC_BUFFERS || type == KMST_SEC_TEXTURES || type == KMST_SEC_SURFACES;
}

static void rst_sr_init_sec(rst_stream_rd_t *sr, const rst_sec_t *sec) {
  sr->base = sec->data;
  sr->fd = sec->fd;
  sr->file_off = sec->file_off;
  sr->len = sec->len;
  sr->pos = 0ULL;
}

static bool rst_sr_bytes(rst_stream_rd_t *sr, void *dst, size_t n) {
  if (n == 0u) return true;
  if ((uint64_t)n > sr->len - sr->pos) return false;
  if (sr->base) {
    memcpy(dst, sr->base + sr->pos, n);
  } else if (sr->fd >= 0) {
    if (!pread_full(sr->fd, dst, n, sr->file_off + sr->pos)) return false;
  } else {
    return false;
  }
  sr->pos += (uint64_t)n;
  return true;
}

static bool rst_sr_u8(rst_stream_rd_t *sr, uint8_t *out) { return rst_sr_bytes(sr, out, 1u); }
static bool rst_sr_u32(rst_stream_rd_t *sr, uint32_t *out) { return rst_sr_bytes(sr, out, 4u); }
static bool rst_sr_u64(rst_stream_rd_t *sr, uint64_t *out) { return rst_sr_bytes(sr, out, 8u); }

static bool rst_sr_raw_ref(rst_stream_rd_t *sr,
                           uint64_t n,
                           const uint8_t **out_ptr,
                           int *out_fd,
                           uint64_t *out_off) {
  *out_ptr = NULL;
  *out_fd = -1;
  *out_off = 0ULL;
  if (n == 0ULL) return true;
  if (n > sr->len - sr->pos) return false;
  if (sr->base) {
    if (sr->pos > (uint64_t)SIZE_MAX || n > (uint64_t)SIZE_MAX) return false;
    *out_ptr = sr->base + sr->pos;
  } else if (sr->fd >= 0) {
    *out_fd = sr->fd;
    *out_off = sr->file_off + sr->pos;
  } else {
    return false;
  }
  sr->pos += n;
  return true;
}

typedef struct {
  uint8_t sha256[KMST_SHA256_LEN];
  uint8_t spv_mac[KMST_SHA256_LEN];
  uint32_t fn_type;
  bool is_binary;
  uint32_t binding_mask;
  uint32_t readonly_mask;
  const uint8_t *spirv;
  size_t spirv_bytes;
} rst_spv_t;

typedef struct {
  uint64_t syn_id;
  uint32_t client_id;
  vk_image_backing_t *bk;
  struct kmtl_texture_desc desc;
  bool can_linear_blit;
} rst_det_t;

static inline uint32_t rst_merge_readonly_mask(uint32_t spec_bmask,
                                               uint32_t spec_rmask,
                                               uint32_t spv_rmask) {
  return (spec_bmask == 0u && spec_rmask == 0u) ? spv_rmask : (spec_rmask & spv_rmask);
}

static bool rst_parse_func_consts(const uint8_t *payload,
                                  size_t payload_len,
                                  char *out_name,
                                  size_t name_cap,
                                  vk_func_const_t **out_consts,
                                  uint32_t *out_num_consts) {
  if (out_consts) *out_consts = NULL;
  if (out_num_consts) *out_num_consts = 0;
  if (!payload || payload_len < sizeof(struct kmtl_function_req)) return false;
  struct kmtl_function_req fr;
  memcpy(&fr, payload, sizeof(fr));
  size_t pos = sizeof(fr);
  if (fr.name_len == 0 || fr.name_len > KMTL_MAX_FN_NAME_LEN || fr.name_len > payload_len - pos ||
      fr.num_constants > 256u) {
    return false;
  }
  if (memchr(payload + pos, 0, fr.name_len) != NULL) return false;
  if (out_name && name_cap > 0) {
    size_t cp = (fr.name_len < name_cap - 1u) ? (size_t)fr.name_len : (name_cap - 1u);
    memcpy(out_name, payload + pos, cp);
    out_name[cp] = '\0';
  }
  uint64_t next_pos = align_up((uint64_t)pos + (uint64_t)fr.name_len, 8u);
  if (next_pos > (uint64_t)payload_len) return false;
  pos = (size_t)next_pos;
  if (fr.num_constants == 0) return (pos == payload_len);

  vk_func_const_t *consts = calloc(fr.num_constants, sizeof(*consts));
  if (!consts) return false;
  for (uint32_t i = 0; i < fr.num_constants; i++) {
    if (pos + sizeof(struct kmtl_func_const) > payload_len) {
      free(consts);
      return false;
    }
    struct kmtl_func_const fc;
    memcpy(&fc, payload + pos, sizeof(fc));
    pos += sizeof(fc);
    uint32_t exp_len = kmtl_func_const_size(fc.data_type);
    uint64_t pad_len = align_up(fc.value_len, 8u);
    if (exp_len == 0 || exp_len > 64u || fc.value_len < exp_len || pad_len > payload_len - pos ||
        fc.index > 65535u) {
      free(consts);
      return false;
    }
    for (uint32_t j = 0; j < i; j++) {
      if (consts[j].index == fc.index) {
        free(consts);
        return false;
      }
    }
    consts[i].index = fc.index;
    consts[i].data_type = fc.data_type;
    consts[i].value_len = exp_len;
    memcpy(consts[i].value, payload + pos, exp_len);
    pos += (size_t)pad_len;
  }
  if (pos != payload_len) {
    free(consts);
    return false;
  }
  if (out_consts && out_num_consts) {
    *out_consts = consts;
    *out_num_consts = fr.num_constants;
  } else {
    free(consts);
  }
  return true;
}

static bool rst_compile_fn_spec_fallback(worker_t *w, vk_fn_spec_t *spec, char *err_buf, size_t err_cap) {
  if (!spec || !spec->lib_blob) return false;
  if (!kido_air2_available()) {
    snprintf(err_buf, err_cap, "libair2 unavailable during checkpoint restore");
    return false;
  }
  air2_target_caps_t caps;
  if (!build_worker_air2_caps(w, &caps)) {
    snprintf(err_buf, err_cap, "air2 caps init failed during checkpoint restore");
    return false;
  }
  if (spec->lib_blob->kind == KMST_LIB_DATA) {
    vk_func_const_t *fc_consts = NULL;
    uint32_t fc_num = 0u;
    if (spec->payload && spec->payload_len > 0u) {
      if (!rst_parse_func_consts(spec->payload, spec->payload_len, NULL, 0u, &fc_consts, &fc_num)) {
        snprintf(err_buf, err_cap, "malformed function constants during checkpoint restore");
        return false;
      }
    }
    uint32_t lib_fn_type = KMTL_FN_TYPE_UNKNOWN;
    (void)lib_blob_resolve_fn_type(w, spec->lib_blob, spec->name, &lib_fn_type, err_buf, err_cap);
    air2_target_caps_t bin_caps;
    if (!build_worker_air2_caps_for_stage(w, lib_fn_type, &bin_caps)) {
      free(fc_consts);
      snprintf(err_buf, err_cap, "air2 stage caps init failed during checkpoint restore");
      return false;
    }
    kido_air2_spirv_t ar = {0};
    kido_spv_info_t spv_info;
    memset(&spv_info, 0, sizeof(spv_info));
    bool air_cache_hit = false;
    bool ok = compile_metallib_cached_and_reflect_blob(w, spec->lib_blob, spec->lib_blob->payload,
                                                       spec->lib_blob->payload_len, spec->name,
                                                       lib_fn_type, fc_consts, fc_num, &bin_caps,
                                                       &ar, &spv_info, &air_cache_hit, err_buf,
                                                       err_cap);
    free(fc_consts);
    if (!ok) {
      return false;
    }
    {
      const char *dp_msg = NULL;
      if (!worker_normalize_spv_draw_params(w, &ar.words, &ar.bytes, NULL, &dp_msg)) {
        free(ar.words);
        snprintf(err_buf, err_cap, "%s", dp_msg ? dp_msg : "DrawParameters unsupported during restore");
        return false;
      }
    }
    if (!w->has_graphics && spv_info.mtl_fn_type != KMTL_FN_TYPE_KERNEL) {
      free(ar.words);
      snprintf(err_buf, err_cap, "restored binary shader failed graphics capability check");
      return false;
    }
    if (spv_info.uses_ray_query && !w->has_raytracing) {
      free(ar.words);
      snprintf(err_buf, err_cap, "restored binary shader requires unsupported ray query");
      return false;
    }
    uint32_t set_idx = (spv_info.mtl_fn_type == KMTL_FN_TYPE_FRAGMENT) ? 1u : 0u;
    uint32_t merged_bmask = ar.binding_mask | spv_info.buf_mask[set_idx];
    if ((merged_bmask & ~KMTL_VALID_BUF_SLOT_MASK) != 0u) {
      free(ar.words);
      snprintf(err_buf, err_cap, "restored binary shader uses unsupported buffer slot >= 31");
      return false;
    }
    if (ar.immediate_size > 0u &&
        (!spv_info.has_push_constants || spv_info.mtl_fn_type == KMTL_FN_TYPE_FRAGMENT ||
         ar.immediate_slot >= KMTL_MAX_BUFFER_SLOTS || ar.immediate_size < 4u ||
         ar.immediate_size > w->max_immediate_bytes ||
         ar.immediate_size > w->props.limits.maxPushConstantsSize ||
         (ar.immediate_size & 3u) != 0u ||
         (merged_bmask & (1u << ar.immediate_slot)) != 0u)) {
      free(ar.words);
      snprintf(err_buf, err_cap, "restored binary shader has invalid immediate push constant layout");
      return false;
    }
    if (!fn_spec_charge_bytes(w, ar.bytes)) {
      free(ar.words);
      snprintf(err_buf, err_cap, "compiled function SPIR-V memory quota exhausted");
      return false;
    }
    spec->spirv = ar.words;
    spec->spirv_bytes = ar.bytes;
    spec->binding_mask = merged_bmask;
    spec->readonly_mask = rst_merge_readonly_mask(ar.binding_mask, ar.readonly_mask,
                                                  spv_info.buf_readonly_mask[set_idx]) &
                          merged_bmask;
    spec->immediate_slot = ar.immediate_slot;
    spec->immediate_size = ar.immediate_size;
    spec->is_binary = true;
    spec->fn_type = spv_info.mtl_fn_type;
    if (!air_cache_hit) {
      worker_note_air2_compile(w, true, ar.words, ar.bytes);
    }
    return true;
  }
  if (spec->lib_blob->kind != KMST_LIB_SOURCE ||
      spec->lib_blob->payload_len < sizeof(struct kmtl_compile_opts)) {
    snprintf(err_buf, err_cap, "malformed source library blob during restore");
    return false;
  }
  const uint8_t *p = spec->lib_blob->payload;
  size_t plen = spec->lib_blob->payload_len;
  struct kmtl_compile_opts co;
  memcpy(&co, p, sizeof(co));
  size_t pos = sizeof(co);
  if (co.source_len == 0 || co.source_len > KMTL_MAX_LIB_SOURCE_BYTES ||
      co.source_len > plen - pos || co.num_macros > 1024u ||
      !kmtl_valid_language_version(co.language_version)) {
    snprintf(err_buf, err_cap, "invalid MSL compile options during restore");
    return false;
  }
  if (memchr(p + pos, 0, co.source_len) != NULL) {
    snprintf(err_buf, err_cap, "embedded NUL byte in restored MSL source");
    return false;
  }
  const char *src = (const char *)(p + pos);
  pos += co.source_len;

  air2_msl_macro_t *macros = NULL;
  if (co.num_macros > 0) {
    macros = calloc(co.num_macros, sizeof(*macros));
    if (!macros) return false;
    for (uint32_t i = 0; i < co.num_macros; i++) {
      if (pos + sizeof(struct kmtl_macro_hdr) > plen) { free(macros); return false; }
      struct kmtl_macro_hdr mh;
      memcpy(&mh, p + pos, sizeof(mh));
      pos += sizeof(mh);
      if (mh.key_len == 0 || mh.key_len > 128u || mh.key_len > plen - pos ||
          memchr(p + pos, 0, mh.key_len) || memchr(p + pos, '\n', mh.key_len) ||
          memchr(p + pos, '\r', mh.key_len)) {
        free(macros);
        return false;
      }
      macros[i].key = (const char *)(p + pos);
      macros[i].key_len = mh.key_len;
      pos += mh.key_len;
      if (mh.val_len > 4096u || mh.val_len > plen - pos ||
          (mh.val_len > 0 && (memchr(p + pos, 0, mh.val_len) ||
                              memchr(p + pos, '\n', mh.val_len) ||
                              memchr(p + pos, '\r', mh.val_len)))) {
        free(macros);
        return false;
      }
      macros[i].val = (const char *)(p + pos);
      macros[i].val_len = mh.val_len;
      pos += mh.val_len;
    }
  }
  if (pos != plen) {
    free(macros);
    snprintf(err_buf, err_cap, "trailing bytes in restored source library blob");
    return false;
  }
  kido_air2_glsl_t glsl;
  memset(&glsl, 0, sizeof(glsl));
  bool gok = compile_msl_glsl_sandboxed(w, src, co.source_len, macros, co.num_macros,
                                        spec->name, w->has_graphics, &caps, &glsl, err_buf, err_cap);
  free(macros);
  if (!gok) return false;

  uint32_t fn_type = glsl.mtl_fn_type;
  if (fn_type == KMTL_FN_TYPE_UNKNOWN || (!w->has_graphics && fn_type != KMTL_FN_TYPE_KERNEL)) {
    kido_air2_glsl_free(&glsl);
    snprintf(err_buf, err_cap, "unsupported shader entry type during restore");
    return false;
  }
  uint32_t glsl_bmask = glsl.binding_mask;
  uint32_t glsl_rmask = glsl.readonly_mask;
  uint32_t *spv = NULL;
  size_t spv_bytes = 0;
  bool sok = compile_glsl_to_spirv(w->glslang_path, glsl.glsl, glsl.bytes, fn_type, w->compile_timeout_ms,
                                   &spv, &spv_bytes, err_buf, err_cap);
  kido_air2_glsl_free(&glsl);
  if (!sok) return false;
  {
    const char *dp_msg = NULL;
    if (!worker_normalize_spv_draw_params(w, &spv, &spv_bytes, NULL, &dp_msg)) {
      free(spv);
      snprintf(err_buf, err_cap, "%s", dp_msg ? dp_msg : "DrawParameters unsupported during restore");
      return false;
    }
  }

  kido_spv_info_t spv_info;
  memset(&spv_info, 0, sizeof(spv_info));
  if (!spv || spv_bytes < 20u || !kido_spirv_reflect(spv, spv_bytes, &spv_info) ||
      spv_info.mtl_fn_type != fn_type) {
    free(spv);
    snprintf(err_buf, err_cap, "recompiled shader failed SPIR-V validation");
    return false;
  }
  uint32_t set_idx = (fn_type == KMTL_FN_TYPE_FRAGMENT) ? 1u : 0u;
  uint32_t merged_bmask = glsl_bmask | spv_info.buf_mask[set_idx];
  if ((merged_bmask & ~KMTL_VALID_BUF_SLOT_MASK) != 0u) {
    free(spv);
    snprintf(err_buf, err_cap, "recompiled source shader uses unsupported buffer slot >= 31");
    return false;
  }
  if (!fn_spec_charge_bytes(w, spv_bytes)) {
    free(spv);
    snprintf(err_buf, err_cap, "compiled function SPIR-V memory quota exhausted");
    return false;
  }
  spec->spirv = spv;
  spec->spirv_bytes = spv_bytes;
  spec->binding_mask = merged_bmask;
  spec->readonly_mask = rst_merge_readonly_mask(glsl_bmask, glsl_rmask,
                                                spv_info.buf_readonly_mask[set_idx]) &
                        merged_bmask;
  spec->fn_type = fn_type;
  spec->is_binary = false;
  worker_note_air2_compile(w, false, spv, spv_bytes);
  return true;
}

static bool rst_restore_library(worker_t *w, uint64_t handle, uint32_t cid, vk_lib_blob_t *blob) {
  if (!blob || blob->ref_count == UINT32_MAX) return false;

  if (blob->kind == KMST_LIB_DATA) {
    size_t idx = w->libraries_cap;
    for (size_t i = 0; i < w->libraries_cap; i++) {
      if (!w->libraries[i].active) { idx = i; break; }
    }
    if (idx == w->libraries_cap) {
      size_t ncap = 0u;
      vk_library_t *nl = (vk_library_t *)safe_grow_array(
          w->libraries, w->libraries_cap, 32u, sizeof(*nl), &ncap, true);
      if (!nl) return false;
      w->libraries = nl;
      w->libraries_cap = ncap;
    }
    vk_lib_blob_t *ret = lib_blob_retain(blob);
    if (!ret) return false;
    vk_library_t *lib = &w->libraries[idx];
    memset(lib, 0, sizeof(*lib));
    lib->active = true;
    lib->handle = handle;
    lib->client_id = cid;
    lib->is_binary = true;
    lib->binary = blob->payload;
    lib->binary_len = blob->payload_len;
    lib->blob = ret;
    return true;
  }

  if (blob->kind != KMST_LIB_SOURCE || blob->payload_len < sizeof(struct kmtl_compile_opts)) {
    return false;
  }
  const uint8_t *p = blob->payload;
  size_t plen = blob->payload_len;
  struct kmtl_compile_opts co;
  memcpy(&co, p, sizeof(co));
  size_t pos = sizeof(co);
  if (co.source_len == 0 || co.source_len > KMTL_MAX_LIB_SOURCE_BYTES ||
      co.source_len > plen - pos || co.num_macros > 1024u ||
      !kmtl_valid_language_version(co.language_version)) {
    return false;
  }
  if (w->total_lib_source_bytes > KMTL_MAX_TOTAL_LIB_SOURCE_BYTES - co.source_len) {
    return false;
  }
  if (memchr(p + pos, 0, co.source_len) != NULL) return false;

  char *src = malloc(co.source_len + 1u);
  if (!src) return false;
  memcpy(src, p + pos, co.source_len);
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
    if (!macros || !mkeys || !mvals) goto fail_src;
    for (uint32_t i = 0; i < co.num_macros; i++) {
      if (pos + sizeof(struct kmtl_macro_hdr) > plen) goto fail_src;
      struct kmtl_macro_hdr mh;
      memcpy(&mh, p + pos, sizeof(mh));
      pos += sizeof(mh);
      if (mh.key_len == 0 || mh.key_len > 128u || mh.key_len > plen - pos) goto fail_src;
      if (memchr(p + pos, 0, mh.key_len) || memchr(p + pos, '\n', mh.key_len) ||
          memchr(p + pos, '\r', mh.key_len)) {
        goto fail_src;
      }
      mkeys[i] = malloc(mh.key_len + 1u);
      if (!mkeys[i]) goto fail_src;
      memcpy(mkeys[i], p + pos, mh.key_len);
      mkeys[i][mh.key_len] = '\0';
      pos += mh.key_len;
      if (mh.val_len > 4096u || mh.val_len > plen - pos) goto fail_src;
      if (mh.val_len > 0 && (memchr(p + pos, 0, mh.val_len) ||
                             memchr(p + pos, '\n', mh.val_len) ||
                             memchr(p + pos, '\r', mh.val_len))) {
        goto fail_src;
      }
      mvals[i] = malloc(mh.val_len + 1u);
      if (!mvals[i]) goto fail_src;
      if (mh.val_len > 0) memcpy(mvals[i], p + pos, mh.val_len);
      mvals[i][mh.val_len] = '\0';
      pos += mh.val_len;
      macro_bytes += (size_t)mh.key_len + (size_t)mh.val_len;
      macros[i].key = mkeys[i];
      macros[i].key_len = mh.key_len;
      macros[i].val = mvals[i];
      macros[i].val_len = mh.val_len;
    }
  }
  if (pos != plen) goto fail_src;
  if (macro_bytes > KMTL_MAX_TOTAL_LIB_SOURCE_BYTES ||
      co.source_len > KMTL_MAX_TOTAL_LIB_SOURCE_BYTES - macro_bytes ||
      w->total_lib_source_bytes > KMTL_MAX_TOTAL_LIB_SOURCE_BYTES - (co.source_len + macro_bytes)) {
    goto fail_src;
  }

  size_t idx = w->libraries_cap;
  for (size_t i = 0; i < w->libraries_cap; i++) {
    if (!w->libraries[i].active) { idx = i; break; }
  }
  if (idx == w->libraries_cap) {
    size_t ncap = 0u;
    vk_library_t *nl = (vk_library_t *)safe_grow_array(
        w->libraries, w->libraries_cap, 32u, sizeof(*nl), &ncap, true);
    if (!nl) goto fail_src;
    w->libraries = nl;
    w->libraries_cap = ncap;
  }
  vk_lib_blob_t *ret = lib_blob_retain(blob);
  if (!ret) goto fail_src;

  vk_library_t *lib = &w->libraries[idx];
  memset(lib, 0, sizeof(*lib));
  lib->active = true;
  lib->handle = handle;
  lib->client_id = cid;
  lib->is_binary = false;
  lib->source = src;
  lib->source_len = co.source_len;
  lib->macro_bytes = macro_bytes;
  lib->macros = macros;
  lib->macro_keys = mkeys;
  lib->macro_vals = mvals;
  lib->num_macros = co.num_macros;
  lib->blob = ret;
  w->total_lib_source_bytes += co.source_len + macro_bytes;
  return true;

fail_src:
  free(src);
  if (mkeys) { for (uint32_t i = 0; i < co.num_macros; i++) free(mkeys[i]); }
  if (mvals) { for (uint32_t i = 0; i < co.num_macros; i++) free(mvals[i]); }
  free(mkeys);
  free(mvals);
  free(macros);
  return false;
}

static bool rst_restore_function(worker_t *w, uint64_t handle, uint32_t cid, vk_fn_spec_t *spec) {
  if (!spec || !spec->spirv || spec->spirv_bytes < 20u || spec->ref_count == UINT32_MAX) return false;
  vk_func_const_t *consts = NULL;
  uint32_t num_consts = 0;
  char parsed_name[KMTL_MAX_FN_NAME_LEN + 1u] = {0};
  if (spec->payload && spec->payload_len > 0) {
    if (!rst_parse_func_consts(spec->payload, spec->payload_len, parsed_name, sizeof(parsed_name),
                               &consts, &num_consts)) {
      return false;
    }
  }

  kido_spv_info_t spv_info;
  memset(&spv_info, 0, sizeof(spv_info));
  if (!kido_spirv_reflect(spec->spirv, spec->spirv_bytes, &spv_info) ||
      spv_info.mtl_fn_type == KMTL_FN_TYPE_UNKNOWN ||
      (spec->fn_type != KMTL_FN_TYPE_UNKNOWN && spec->fn_type != spv_info.mtl_fn_type) ||
      (!w->has_graphics && spv_info.mtl_fn_type != KMTL_FN_TYPE_KERNEL)) {
    free(consts);
    return false;
  }
  uint32_t fn_type = spv_info.mtl_fn_type;
  uint32_t set_idx = (fn_type == KMTL_FN_TYPE_FRAGMENT) ? 1u : 0u;
  uint32_t bmask = spec->binding_mask | spv_info.buf_mask[set_idx];
  if ((bmask & ~KMTL_VALID_BUF_SLOT_MASK) != 0u) {
    free(consts);
    return false;
  }
  uint32_t rmask = rst_merge_readonly_mask(spec->binding_mask, spec->readonly_mask,
                                           spv_info.buf_readonly_mask[set_idx]) &
                   bmask;

  size_t idx = w->functions_cap;
  for (size_t i = 0; i < w->functions_cap; i++) {
    if (!w->functions[i].active) { idx = i; break; }
  }
  if (idx == w->functions_cap) {
    size_t ncap = 0u;
    vk_function_t *nf = (vk_function_t *)safe_grow_array(
        w->functions, w->functions_cap, 64u, sizeof(*nf), &ncap, true);
    if (!nf) {
      free(consts);
      return false;
    }
    w->functions = nf;
    w->functions_cap = ncap;
  }
  vk_fn_spec_t *ret = fn_spec_retain(spec);
  if (!ret) {
    free(consts);
    return false;
  }

  vk_function_t *fn = &w->functions[idx];
  memset(fn, 0, sizeof(*fn));
  fn->active = true;
  fn->handle = handle;
  fn->client_id = cid;
  fn->fn_type = fn_type;
  snprintf(fn->name, sizeof(fn->name), "%s", spec->name[0] ? spec->name : parsed_name);
  fn->spirv = spec->spirv;
  fn->spirv_bytes = spec->spirv_bytes;
  fn->binding_mask = bmask;
  fn->readonly_mask = rmask;
  fn->immediate_slot = spec->immediate_slot;
  fn->immediate_size = spec->immediate_size;
  fn->spv_info = spv_info;
  fn->consts = consts;
  fn->num_consts = num_consts;
  fn->is_binary = spec->is_binary;
  fn->spec = ret;
  return true;
}

static bool rst_restore_compute_pso(worker_t *w,
                                    uint64_t handle,
                                    uint32_t cid,
                                    vk_fn_spec_t *spec,
                                    uint64_t max_tg_in,
                                    uint64_t pso_flags) {
  if (!spec || !spec->spirv || spec->spirv_bytes < 20u || spec->ref_count == UINT32_MAX) return false;
  vk_func_const_t *consts = NULL;
  uint32_t num_consts = 0;
  if (spec->payload && spec->payload_len > 0) {
    if (!rst_parse_func_consts(spec->payload, spec->payload_len, NULL, 0, &consts, &num_consts)) {
      return false;
    }
  }
  kido_spv_info_t spv_info;
  memset(&spv_info, 0, sizeof(spv_info));
  if (!kido_spirv_reflect(spec->spirv, spec->spirv_bytes, &spv_info) ||
      spv_info.mtl_fn_type != KMTL_FN_TYPE_KERNEL) {
    free(consts);
    return false;
  }
  uint32_t bmask = spec->binding_mask | spv_info.buf_mask[0];
  if ((bmask & ~KMTL_VALID_BUF_SLOT_MASK) != 0u) {
    free(consts);
    return false;
  }
  uint32_t rmask = rst_merge_readonly_mask(spec->binding_mask, spec->readonly_mask,
                                           spv_info.buf_readonly_mask[0]) &
                   bmask;

  uint32_t dev_max_tg = w->props.limits.maxComputeWorkGroupInvocations;
  uint32_t max_tg = (max_tg_in > 0 && max_tg_in <= dev_max_tg) ? (uint32_t)max_tg_in : dev_max_tg;

  bool needs_storage_fmt_spec = stage_needs_storage_fmt_spec(w, &spv_info, 0u);
  VkShaderModule shader = VK_NULL_HANDLE;
  if (!needs_storage_fmt_spec) {
    VkShaderModuleCreateInfo smci = {
        .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
        .codeSize = spec->spirv_bytes,
        .pCode = spec->spirv,
    };
    if (vkCreateShaderModule(w->device, &smci, NULL, &shader) != VK_SUCCESS) {
      free(consts);
      return false;
    }
  }

  bool has_pc = (spec->immediate_size > 0u) || spv_info.has_push_constants;
  uint32_t pcr_size = has_pc ? ((spec->immediate_size > 0u) ? spec->immediate_size : 128u) : 0u;
  if (has_pc && (pcr_size > w->props.limits.maxPushConstantsSize || (pcr_size & 3u) != 0u)) {
    vkDestroyShaderModule(w->device, shader, NULL);
    free(consts);
    return false;
  }
  VkDescriptorSetLayout dsl = VK_NULL_HANDLE;
  VkPipelineLayout pl = VK_NULL_HANDLE;
  bool ds_is_push = false;
  if (!worker_acquire_comp_layout(w, bmask, &spv_info, pcr_size, &dsl, &pl, &ds_is_push)) {
    vkDestroyShaderModule(w->device, shader, NULL);
    free(consts);
    return false;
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
      worker_release_comp_layout(w, dsl, pl);
      vkDestroyShaderModule(w->device, shader, NULL);
      free(consts);
      return false;
    }
    w->pipelines = np;
    w->pipelines_cap = ncap;
  }
  vk_fn_spec_t *ret = fn_spec_retain(spec);
  if (!ret) {
    worker_release_comp_layout(w, dsl, pl);
    vkDestroyShaderModule(w->device, shader, NULL);
    free(consts);
    return false;
  }

  vk_pipeline_t *p = &w->pipelines[idx];
  memset(p, 0, sizeof(*p));
  p->needs_storage_fmt_spec = needs_storage_fmt_spec;
  p->ds_is_push = ds_is_push;
  if (spec->spirv && spec->spirv_bytes >= 20u &&
      kido_vk_tg_spec_inspect(spec->spirv, spec->spirv_bytes, &p->tg_plan)) {
    p->has_tg_spec = (p->tg_plan.num_vars > 0u);
  }
  p->active = true;
  p->handle = handle;
  p->internal_id = ++w->next_pso_internal_id;
  if (p->internal_id == 0ULL) p->internal_id = ++w->next_pso_internal_id;
  p->client_id = cid;
  p->shader = shader;
  p->has_push_constants = has_pc;
  p->spv_writable_buf_mask = kido_spv_compute_writable_buf_mask(&spv_info);
  p->spv_ubo_buf_mask = kido_spv_compute_ubo_buf_mask(&spv_info);
  p->ds_layout = dsl;
  p->pipe_layout = pl;
  p->binding_mask = bmask;
  p->readonly_mask = rmask;
  p->immediate_slot = spec->immediate_slot;
  p->immediate_size = spec->immediate_size;
  p->spv_info = spv_info;
  p->max_tg = max_tg;
  p->pso_flags = pso_flags;
  p->is_binary = spec->is_binary;
  p->consts = consts;
  p->num_consts = num_consts;
  p->fn_spec = ret;
  return true;
}

static bool rst_restore_buffer(worker_t *w,
                               uint64_t handle,
                               uint32_t cid,
                               uint64_t resource_options,
                               uint64_t shm_off,
                               uint64_t aligned_len,
                               uint64_t requested_len,
                               uint64_t shm_len) {
  if (handle == 0ULL || handle >= KMTL_PTR_TAG_BYTES) return false;
  if (aligned_len == 0 || requested_len > aligned_len || shm_len < aligned_len ||
      shm_off > w->shm_size || shm_len > w->shm_size - shm_off) {
    return false;
  }
  if (w->props.limits.maxStorageBufferRange > 0u &&
      aligned_len > (uint64_t)w->props.limits.maxStorageBufferRange) {
    return false;
  }
  if (!vram_budget_allows(w, shm_len)) return false;
  if (!kmtl_shm_reserve(&w->shm_alloc, shm_off, shm_len)) return false;

  VkBuffer buf = VK_NULL_HANDLE;
  VkDeviceMemory mem = VK_NULL_HANDLE;
  void *mapped = NULL;
  int dmabuf_fd = -1;
  bool is_dmabuf = false;
  bool is_host_ptr = false;

  if (w->buf_tier == KMTL_BUF_TIER_DMABUF) {
    is_dmabuf = try_alloc_dmabuf_vk_buffer(w, shm_off, aligned_len, shm_len, &buf, &mem,
                                           &dmabuf_fd, NULL);
  } else if (w->buf_tier == KMTL_BUF_TIER_HOST_PTR) {
    is_host_ptr = try_alloc_host_ptr_vk_buffer(w, shm_off, aligned_len, shm_len, &buf, &mem);
  }
  if (!is_dmabuf && !is_host_ptr) {
    if (!alloc_host_visible_vk_buffer(w, aligned_len, &buf, &mem, &mapped)) {
      kmtl_shm_free(&w->shm_alloc, shm_off, shm_len);
      return false;
    }
    if (mapped && w->shm_base) {
      memcpy(mapped, w->shm_base + shm_off, (size_t)aligned_len);
    }
  }
#if defined(__aarch64__)
  else if (!w->profile.dma_coherent && w->shm_base) {
    /* Host copied BAR4 pages into memfd outside KVM Stage-2 dirty tracking: clean+invalidate to PoC! */
    arm64_flush_poc_parallel(w, w->shm_base + shm_off, (size_t)shm_len, true);
  }
#endif

  size_t idx = w->buffers_cap;
  for (size_t i = 0; i < w->buffers_cap; i++) {
    if (!w->buffers[i].active) { idx = i; break; }
  }
  if (idx == w->buffers_cap) {
    size_t ncap = 0u;
    vk_buffer_t *nb = (vk_buffer_t *)safe_grow_array(
        w->buffers, w->buffers_cap, 64u, sizeof(*nb), &ncap, true);
    if (!nb) {
      if (mapped) vkUnmapMemory(w->device, mem);
      vkDestroyBuffer(w->device, buf, NULL);
      vkFreeMemory(w->device, mem, NULL);
      if (dmabuf_fd >= 0) close(dmabuf_fd);
      kmtl_shm_free(&w->shm_alloc, shm_off, shm_len);
      return false;
    }
    for (size_t k = w->buffers_cap; k < ncap; k++) nb[k].dmabuf_fd = -1;
    w->buffers = nb;
    w->buffers_cap = ncap;
  }

  vk_buffer_t *slot = &w->buffers[idx];
  memset(slot, 0, sizeof(*slot));
  slot->active = true;
  slot->handle = handle;
  slot->client_id = cid;
  slot->resource_options = resource_options;
  slot->backing = KMTL_BACKING_BAR4;
  slot->shm_offset = shm_off;
  slot->shm_len = shm_len;
  slot->aligned_len = aligned_len;
  slot->requested_len = requested_len;
  slot->is_dmabuf = is_dmabuf;
  slot->is_host_ptr = is_host_ptr;
  slot->dmabuf_fd = dmabuf_fd;
  slot->gpu_write_gen = 0x8000000000000000ULL | (monotonic_ns() & 0x7FFFFFFFFFFFFFFFULL);
  slot->buffer = buf;
  slot->memory = mem;
  slot->mapped = mapped;
  w->used_bytes += shm_len;
  return true;
}

static bool rst_restore_private_buffer(worker_t *w,
                                       uint64_t handle,
                                       uint32_t cid,
                                       uint64_t resource_options,
                                       uint64_t aligned_len,
                                       uint64_t requested_len,
                                       uint8_t dkind,
                                       const uint8_t *raw,
                                       int raw_fd,
                                       uint64_t raw_fd_off,
                                       uint64_t dlen,
                                       uint64_t *zero_bytes_restored,
                                       uint64_t max_zero_bytes,
                                       bool *out_gpu_fatal) {
  if (handle == 0ULL || handle >= KMTL_PTR_TAG_BYTES) return false;
  if (aligned_len == 0ULL || requested_len > aligned_len ||
      (aligned_len % (uint64_t)w->host_page_size) != 0ULL) {
    return false;
  }
  uint64_t max_priv = vk_max_private_buffer_length(w);
  if (max_priv > 0ULL && aligned_len > max_priv) return false;
  if (dkind == (uint8_t)KMST_DATA_RAW) {
    if (dlen > aligned_len || (dlen > 0ULL && !raw && raw_fd < 0)) return false;
  } else if (dkind == (uint8_t)KMST_DATA_ZERO) {
    if (dlen != 0ULL) return false;
  } else {
    /* Private buffers must explicitly specify KMST_DATA_ZERO or KMST_DATA_RAW. */
    return false;
  }
  if (dkind == (uint8_t)KMST_DATA_ZERO && zero_bytes_restored) {
    if (aligned_len > max_zero_bytes || *zero_bytes_restored > max_zero_bytes - aligned_len) {
      return false;
    }
    *zero_bytes_restored += aligned_len;
  }
  if (!vram_budget_allows(w, aligned_len)) return false;

  VkBuffer buf = VK_NULL_HANDLE;
  VkDeviceMemory mem = VK_NULL_HANDLE;
  uint64_t vram_bytes = 0ULL;
  if (!alloc_private_vk_buffer(w, aligned_len, &buf, &mem, &vram_bytes, NULL)) {
    return false;
  }

  bool buf_gpu_fatal = false;
  uint64_t max_staged = 0ULL;
  bool needs_clear = true;
  if (dkind == (uint8_t)KMST_DATA_RAW && dlen > 0ULL) {
    if (!w->xfer_staging_ptr || w->slot_staging_bytes == 0ULL) {
      goto fail_priv_buf;
    }
    uint64_t done = 0ULL;
    while (done < dlen) {
      uint64_t chunk = dlen - done;
      if (chunk > w->slot_staging_bytes) chunk = w->slot_staging_bytes;
      if (raw) {
        memcpy(w->xfer_staging_ptr, raw + done, (size_t)chunk);
      } else if (!pread_full(raw_fd, w->xfer_staging_ptr, (size_t)chunk, raw_fd_off + done)) {
        if (chunk > max_staged) max_staged = chunk;
        goto fail_priv_buf;
      }
      if (chunk > max_staged) max_staged = chunk;
      if (!vk_aux_xfer_buffer(w, buf, done, w->xfer_staging_buf, chunk, true, &buf_gpu_fatal)) {
        goto fail_priv_buf;
      }
      memset(w->xfer_staging_ptr, 0, (size_t)chunk);
      done += chunk;
    }
    max_staged = 0ULL;
    if (dlen < aligned_len) {
      uint64_t tail_off = align_up(dlen, 4ULL);
      if (tail_off > dlen) {
        uint64_t pad = tail_off - dlen;
        memset(w->xfer_staging_ptr, 0, (size_t)pad);
        if (!vk_aux_xfer_buffer(w, buf, dlen, w->xfer_staging_buf, pad, true, &buf_gpu_fatal)) {
          goto fail_priv_buf;
        }
      }
      if (tail_off < aligned_len &&
          !vk_aux_fill_buffer_zero(w, buf, tail_off, aligned_len - tail_off, &buf_gpu_fatal)) {
        goto fail_priv_buf;
      }
    }
    needs_clear = false;
  }

  size_t idx = w->buffers_cap;
  for (size_t i = 0; i < w->buffers_cap; i++) {
    if (!w->buffers[i].active) { idx = i; break; }
  }
  if (idx == w->buffers_cap) {
    size_t ncap = 0u;
    vk_buffer_t *nb = (vk_buffer_t *)safe_grow_array(
        w->buffers, w->buffers_cap, 64u, sizeof(*nb), &ncap, true);
    if (!nb) {
      goto fail_priv_buf;
    }
    for (size_t k = w->buffers_cap; k < ncap; k++) nb[k].dmabuf_fd = -1;
    w->buffers = nb;
    w->buffers_cap = ncap;
  }

  vk_buffer_t *slot = &w->buffers[idx];
  memset(slot, 0, sizeof(*slot));
  slot->active = true;
  slot->handle = handle;
  slot->client_id = cid;
  slot->resource_options = resource_options;
  slot->backing = KMTL_BACKING_PRIVATE_VRAM;
  slot->shm_offset = KMTL_SHM_OFFSET_NONE;
  slot->shm_len = 0ULL;
  slot->vram_bytes = vram_bytes;
  slot->aligned_len = aligned_len;
  slot->requested_len = requested_len;
  slot->is_private = true;
  slot->needs_clear = needs_clear;
  slot->gpu_write_gen = 0x8000000000000000ULL | (monotonic_ns() & 0x7FFFFFFFFFFFFFFFULL);
  slot->dmabuf_fd = -1;
  slot->buffer = buf;
  slot->memory = mem;
  slot->mapped = NULL;
  w->private_buf_vram_bytes += vram_bytes;
  return true;

fail_priv_buf:
  if (buf_gpu_fatal && out_gpu_fatal) *out_gpu_fatal = true;
  if ((!buf_gpu_fatal && !w->aux_gpu_fault) || vkDeviceWaitIdle(w->device) == VK_SUCCESS) {
    if (max_staged > 0ULL && w->xfer_staging_ptr) {
      memset(w->xfer_staging_ptr, 0, (size_t)max_staged);
    }
    vkDestroyBuffer(w->device, buf, NULL);
    vkFreeMemory(w->device, mem, NULL);
  }
  return false;
}

static bool rst_upload_tex_subimgs(worker_t *w,
                                   rst_stream_rd_t *r,
                                   vk_image_backing_t *bk,
                                   const struct kmtl_texture_desc *td,
                                   bool ckpt_sw_bc_decoded,
                                   bool apply,
                                   uint64_t *zero_bytes_io,
                                   uint64_t max_zero_bytes,
                                   bool *out_gpu_fatal) {
  uint32_t nsub = 0;
  if (!rst_sr_u32(r, &nsub)) return false;
  if (nsub > KMST_MAX_TEX_SUBIMGS) return false;
  kido_vk_pixfmt_t pf;
  kido_vk_pixfmt_t wire_pf;
  memset(&pf, 0, sizeof(pf));
  memset(&wire_pf, 0, sizeof(wire_pf));
  bool decode_on_restore = false;
  bool sw_astc_lazy_restore = false;
  if (apply && bk && td) {
    if (bk->sw_astc_mtl_fmt != 0u && bk->astc_shadow != NULL) {
      pf = bk->pixfmt;
      if (!kido_vk_map_pixel_format(bk->sw_astc_mtl_fmt, false, &wire_pf)) return false;
      sw_astc_lazy_restore = true;
    } else {
      if (!worker_resolve_tex_pixfmt(w, td->pixel_format, bk->sw_bc_mtl_fmt != 0u, &pf, NULL)) return false;
      if (bk->sw_bc_mtl_fmt != 0u && !ckpt_sw_bc_decoded) {
        if (!kido_vk_map_pixel_format(bk->sw_bc_mtl_fmt, false, &wire_pf)) return false;
        decode_on_restore = true;
      } else {
        wire_pf = pf;
      }
    }
  }
  bool any_raw = false;
  for (uint32_t k = 0; k < nsub; k++) {
    uint32_t s = 0, m = 0, asp = 0, sw = 0, sh = 0, sd = 0;
    uint64_t bpr = 0, bpi = 0, dlen = 0;
    uint8_t dkind = 0;
    if (!rst_sr_u32(r, &s) || !rst_sr_u32(r, &m) || !rst_sr_u32(r, &asp) ||
        !rst_sr_u32(r, &sw) || !rst_sr_u32(r, &sh) || !rst_sr_u32(r, &sd) ||
        !rst_sr_u64(r, &bpr) || !rst_sr_u64(r, &bpi) ||
        !rst_sr_u8(r, &dkind) || !rst_sr_u64(r, &dlen)) {
      return false;
    }
    if (dkind > (uint8_t)KMST_DATA_RAW) return false;
    if ((dkind == (uint8_t)KMST_DATA_NONE || dkind == (uint8_t)KMST_DATA_ZERO) && dlen != 0ULL) {
      return false;
    }
    const uint8_t *raw = NULL;
    int raw_fd = -1;
    uint64_t raw_fd_off = 0ULL;
    if (dlen > 0ULL && !rst_sr_raw_ref(r, dlen, &raw, &raw_fd, &raw_fd_off)) {
      return false;
    }
    if (!apply || !bk || !td) continue;

    vk_image_backing_t *dst_bk = bk;
    kido_vk_pixfmt_t dst_pf = pf;
    kido_vk_pixfmt_t dst_wire_pf = wire_pf;
    uint32_t dst_slice = s;
    uint32_t dst_tex_type = td->texture_type;
    if (pf.is_ycbcr_2p) {
      if (m != 0u || s > 1u) return false;
      if (s == 1u) {
        if (!bk->plane1_backing) return false;
        dst_bk = bk->plane1_backing;
        dst_pf.vk_format = pf.plane1_vk_format;
        dst_pf.block_bytes = pf.plane1_block_bytes;
        dst_wire_pf = dst_pf;
      }
      dst_slice = 0u;
      dst_tex_type = 2u;
    } else {
      if (m >= bk->mip_levels || m >= 16u) return false;
      if (td->texture_type == 7u ? (s != 0u) : (s >= bk->array_layers)) return false;
    }

    uint32_t aidx = (dst_pf.is_depth && dst_pf.is_stencil && asp == 2u) ? 1u : 0u;
    ckpt_subimg_t si;
    if (!ckpt_compute_subimg(dst_tex_type, dst_bk->width, dst_bk->height, dst_bk->depth, &dst_pf,
                             m, aidx, &si)) {
      return false;
    }
    ckpt_subimg_t wire_si = si;
    if ((decode_on_restore || sw_astc_lazy_restore) &&
        !ckpt_compute_subimg(dst_tex_type, dst_bk->width, dst_bk->height, dst_bk->depth,
                             &dst_wire_pf, m, aidx, &wire_si)) {
      return false;
    }
    if (asp != wire_si.aspect_code || sw != wire_si.w || sh != wire_si.h || sd != wire_si.d) return false;
    if (dkind == KMST_DATA_NONE) {
      if (dlen != 0ULL) return false;
      continue;
    }
    if (dkind == KMST_DATA_RAW) {
      if ((!raw && raw_fd < 0) || dlen != wire_si.total_bytes) return false;
      if (sw_astc_lazy_restore) {
        /* Lazy ASTC fork/restore: store compact original ASTC blocks in shadow, decode on first GPU use. */
        if (dlen > KMST_MAX_RESTORE_BYTES || dlen > (uint64_t)SIZE_MAX) return false;
        uint8_t *raw_tmp = NULL;
        const uint8_t *astc_src = raw;
        if (!astc_src) {
          raw_tmp = malloc((size_t)dlen);
          if (!raw_tmp || !pread_full(raw_fd, raw_tmp, (size_t)dlen, raw_fd_off)) {
            free(raw_tmp);
            return false;
          }
          astc_src = raw_tmp;
        }
        uint64_t max_sh = vk_astc_shadow_budget_cap(w, dst_bk->astc_shadow);
        uint64_t delta = 0ULL;
        bool wok = kido_astc_shadow_write_region(
            dst_bk->astc_shadow, dst_slice, m, 0u, 0u, 0u, wire_si.w, wire_si.h, wire_si.d,
            astc_src, (size_t)dlen, wire_si.bpr, wire_si.bpi, max_sh, &delta);
        free(raw_tmp);
        if (!wok) return false;
        w->tex_vram_bytes += delta;
        if (!kido_astc_shadow_set_subimg_dirty(dst_bk->astc_shadow, dst_slice, m, true)) {
          return false;
        }
        any_raw = true;
        continue;
      }
      bool full_sub = backing_region_covers_full_mip(dst_bk, m, 0u, 0u, 0u, si.w, si.h, si.d,
                                                     dst_slice, 1u, si.vk_aspect);
      if (full_sub) {
        dst_bk->needs_clear_mip_mask &= ~(1u << m);
      } else if (!ensure_backing_cleared_aux(w, dst_bk, m, 1u)) {
        if (out_gpu_fatal) *out_gpu_fatal = w->aux_gpu_fault;
        return false;
      }
      if (decode_on_restore) {
        if (si.total_bytes > (uint64_t)SIZE_MAX || dlen > KMST_MAX_RESTORE_BYTES ||
            dlen > (uint64_t)SIZE_MAX) {
          return false;
        }
        uint8_t *raw_tmp = NULL;
        const uint8_t *bc_src = raw;
        if (!bc_src) {
          raw_tmp = malloc((size_t)dlen);
          if (!raw_tmp || !pread_full(raw_fd, raw_tmp, (size_t)dlen, raw_fd_off)) {
            free(raw_tmp);
            return false;
          }
          bc_src = raw_tmp;
        }
        uint8_t *dec_buf = malloc((size_t)si.total_bytes);
        if (!dec_buf) {
          free(raw_tmp);
          return false;
        }
        bool dec_ok = kido_bc_decode_region(dst_bk->sw_bc_mtl_fmt, bc_src, (size_t)dlen,
                                            wire_si.bpr, wire_si.bpi, dec_buf,
                                            (size_t)si.total_bytes, si.bpr, si.bpi,
                                            si.w, si.h, si.d);
        free(raw_tmp);
        if (dec_ok) {
          dec_ok = ckpt_upload_subimg_chunked(w, dst_bk, dst_tex_type, dst_slice, m, &si, dec_buf,
                                              -1, 0ULL, out_gpu_fatal);
        }
        free(dec_buf);
        if (!dec_ok) return false;
      } else if (dst_pf.is_d32s8_fallback_d24s8 && si.vk_aspect == VK_IMAGE_ASPECT_DEPTH_BIT) {
        if (si.total_bytes > (uint64_t)SIZE_MAX || dlen > KMST_MAX_RESTORE_BYTES ||
            dlen > (uint64_t)SIZE_MAX) {
          return false;
        }
        uint8_t *raw_tmp = NULL;
        const uint8_t *d32_src = raw;
        if (!d32_src) {
          raw_tmp = malloc((size_t)dlen);
          if (!raw_tmp || !pread_full(raw_fd, raw_tmp, (size_t)dlen, raw_fd_off)) {
            free(raw_tmp);
            return false;
          }
          d32_src = raw_tmp;
        }
        uint8_t *d24_buf = malloc((size_t)si.total_bytes);
        if (!d24_buf) {
          free(raw_tmp);
          return false;
        }
        kido_vk_f32_to_d24_unorm(d32_src, d24_buf, (uint32_t)(si.total_bytes / 4ULL));
        free(raw_tmp);
        bool up_ok = ckpt_upload_subimg_chunked(w, dst_bk, dst_tex_type, dst_slice, m, &si,
                                                d24_buf, -1, 0ULL, out_gpu_fatal);
        free(d24_buf);
        if (!up_ok) return false;
      } else {
        if (!ckpt_upload_subimg_chunked(w, dst_bk, dst_tex_type, dst_slice, m, &si, raw, raw_fd,
                                        raw_fd_off, out_gpu_fatal)) {
          return false;
        }
      }
      any_raw = true;
    } else if (dkind == KMST_DATA_ZERO) {
      if (dlen != 0ULL) return false;
      uint64_t zero_acct = sw_astc_lazy_restore ? wire_si.total_bytes : si.total_bytes;
      if (zero_bytes_io) {
        if (zero_acct > max_zero_bytes || *zero_bytes_io > max_zero_bytes - zero_acct) {
          return false;
        }
        *zero_bytes_io += zero_acct;
      }
      if (sw_astc_lazy_restore) {
        /* Shadow subimages start implicitly zero; only clear if an earlier RAW record wrote this slot. */
        uint64_t prev_bytes = 0ULL;
        const uint8_t *prev_data = kido_astc_shadow_get_subimg(
            dst_bk->astc_shadow, dst_slice, m, &prev_bytes, NULL, NULL, NULL);
        if (prev_data != NULL && prev_bytes > 0ULL && prev_bytes <= (uint64_t)SIZE_MAX) {
          uint8_t *zbuf = calloc(1, (size_t)prev_bytes);
          if (!zbuf) return false;
          uint64_t zdelta = 0ULL;
          bool zok = kido_astc_shadow_write_region(dst_bk->astc_shadow, dst_slice, m, 0u, 0u, 0u,
                                                   wire_si.w, wire_si.h, wire_si.d, zbuf,
                                                   (size_t)prev_bytes, wire_si.bpr, wire_si.bpi,
                                                   KIDO_ASTC_MAX_SHADOW_BYTES, &zdelta);
          free(zbuf);
          if (!zok) return false;
          (void)kido_astc_shadow_set_subimg_dirty(dst_bk->astc_shadow, dst_slice, m, false);
        }
        continue;
      }
      /* Untouched mips stay lazily zero-cleared; only re-zero if an earlier RAW record cleared the flag. */
      if (any_raw || (dst_bk->needs_clear_mip_mask & (1u << m)) == 0u) {
        if (!ckpt_upload_subimg_chunked(w, dst_bk, dst_tex_type, dst_slice, m, &si, NULL, -1, 0ULL,
                                        out_gpu_fatal)) {
          return false;
        }
        if (backing_region_covers_full_mip(dst_bk, m, 0u, 0u, 0u, si.w, si.h, si.d, dst_slice, 1u,
                                           si.vk_aspect)) {
          dst_bk->needs_clear_mip_mask &= ~(1u << m);
        }
      }
    }
  }
  return true;
}

static bool rst_restore_render_pso(worker_t *w,
                                   uint64_t handle,
                                   uint32_t cid,
                                   vk_fn_spec_t *vtx_spec,
                                   vk_fn_spec_t *frag_spec,
                                   const uint8_t *in_payload,
                                   size_t in_len) {
  if (!w->has_graphics) return false;
  if (!vtx_spec || !vtx_spec->spirv || vtx_spec->spirv_bytes < 20u ||
      vtx_spec->ref_count == UINT32_MAX ||
      !in_payload || in_len < sizeof(struct kmtl_render_pipeline_desc) || in_len > 65536u) {
    return false;
  }
  if (frag_spec && (!frag_spec->spirv || frag_spec->spirv_bytes < 20u ||
                    frag_spec->ref_count == UINT32_MAX)) {
    return false;
  }

  struct kmtl_render_pipeline_desc rpd;
  memcpy(&rpd, in_payload, sizeof(rpd));
  if (rpd.num_vertex_attrs > KMTL_MAX_VERTEX_ATTRS ||
      rpd.num_vertex_layouts > KMTL_MAX_VERTEX_LAYOUTS ||
      rpd.label_len > 1024u || rpd.input_primitive_topology > 3u) {
    return false;
  }
  size_t need = sizeof(rpd) +
                (size_t)rpd.num_vertex_attrs * sizeof(struct kmtl_vertex_attr_desc) +
                (size_t)rpd.num_vertex_layouts * sizeof(struct kmtl_vertex_layout_desc) +
                (size_t)rpd.label_len;
  if (need != in_len) return false;

  uint32_t samples = rpd.raster_sample_count ? rpd.raster_sample_count : 1u;
  VkSampleCountFlagBits vk_samples = VK_SAMPLE_COUNT_1_BIT;
  if (!kido_vk_map_sample_count(samples, &vk_samples)) return false;

  vk_render_pipeline_t tmp;
  memset(&tmp, 0, sizeof(tmp));
  tmp.sample_count = samples;
  tmp.alpha_to_coverage = (rpd.flags & KMTL_RPSO_FLAG_ALPHA_TO_COVERAGE) != 0;
  tmp.alpha_to_one = (rpd.flags & KMTL_RPSO_FLAG_ALPHA_TO_ONE) != 0;
  tmp.raster_enabled = (rpd.flags & KMTL_RPSO_FLAG_RASTER_ENABLED) != 0;
  tmp.default_topo_class = (rpd.input_primitive_topology == 1u)   ? 0u
                           : (rpd.input_primitive_topology == 2u) ? 1u
                                                                  : 2u;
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
        return false;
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
      return false;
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
    if (!kido_vk_map_pixel_format_ex(rpd.depth_pixel_format, worker_fmt_flags(w), &dpf) || !dpf.is_depth) return false;
    tmp.depth_format = dpf.vk_format;
  }
  if (rpd.stencil_pixel_format != 0) {
    kido_vk_pixfmt_t spf;
    if (!kido_vk_map_pixel_format_ex(rpd.stencil_pixel_format, worker_fmt_flags(w), &spf) || !spf.is_stencil) return false;
    tmp.stencil_format = spf.vk_format;
  }
  if (tmp.depth_format != VK_FORMAT_UNDEFINED && tmp.stencil_format != VK_FORMAT_UNDEFINED &&
      tmp.depth_format != tmp.stencil_format) {
    return false;
  }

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
    return false;
  }

  kido_spv_info_t vspv, fspv;
  memset(&vspv, 0, sizeof(vspv));
  memset(&fspv, 0, sizeof(fspv));
  if (!kido_spirv_reflect(vtx_spec->spirv, vtx_spec->spirv_bytes, &vspv) ||
      vspv.mtl_fn_type != KMTL_FN_TYPE_VERTEX) {
    return false;
  }
  if (frag_spec &&
      (!kido_spirv_reflect(frag_spec->spirv, frag_spec->spirv_bytes, &fspv) ||
       fspv.mtl_fn_type != KMTL_FN_TYPE_FRAGMENT)) {
    return false;
  }
  if ((vspv.uses_clip_distance && !w->has_shader_clip_distance) ||
      (frag_spec && fspv.uses_clip_distance && !w->has_shader_clip_distance) ||
      (vspv.uses_shader_layer && !w->has_shader_output_layer) ||
      (frag_spec && fspv.uses_shader_layer && !w->has_shader_output_layer) ||
      (frag_spec && fspv.uses_stencil_export && !w->has_stencil_export) ||
      (frag_spec && fspv.uses_sample_shading && !w->has_sample_rate_shading) ||
      (!w->has_vertex_stores_and_atomics && kido_spv_uses_storage_stores_or_atomics(&vspv, 0u))) {
    return false;
  }

  bool vtx_needs_sfmt = stage_needs_storage_fmt_spec(w, &vspv, 0u);
  bool frag_needs_sfmt = frag_spec && stage_needs_storage_fmt_spec(w, &fspv, 1u);
  tmp.vtx_needs_storage_fmt_spec = vtx_needs_sfmt;
  tmp.frag_needs_storage_fmt_spec = frag_needs_sfmt;

  if (!vtx_needs_sfmt) {
    VkShaderModuleCreateInfo vsmci = {
        .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
        .codeSize = vtx_spec->spirv_bytes,
        .pCode = vtx_spec->spirv,
    };
    if (vkCreateShaderModule(w->device, &vsmci, NULL, &tmp.vtx_shader) != VK_SUCCESS) return false;
  }
  snprintf(tmp.vtx_entry, sizeof(tmp.vtx_entry), "%s", vspv.entry_name[0] ? vspv.entry_name : "main");
  tmp.vtx_spv = vspv;
  tmp.vtx_is_binary = vtx_spec->is_binary;

  uint32_t *remapped_frag_spv = NULL;
  size_t remapped_frag_bytes = 0u;
  if (frag_spec) {
    if (!vk_rpso_link_frag_spirv(w, vtx_spec, frag_spec,
                                 &remapped_frag_spv, &remapped_frag_bytes)) {
      if (tmp.vtx_shader) vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
      return false;
    }
    if (!frag_needs_sfmt) {
      const uint32_t *frag_spv_use = remapped_frag_spv ? remapped_frag_spv : frag_spec->spirv;
      size_t frag_bytes_use = remapped_frag_spv ? remapped_frag_bytes : frag_spec->spirv_bytes;
      VkShaderModuleCreateInfo fsmci = {
          .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
          .codeSize = frag_bytes_use,
          .pCode = frag_spv_use,
      };
      if (vkCreateShaderModule(w->device, &fsmci, NULL, &tmp.frag_shader) != VK_SUCCESS) {
        free(remapped_frag_spv);
        if (tmp.vtx_shader) vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
        return false;
      }
    } else if (remapped_frag_spv) {
      tmp.linked_frag_spirv = remapped_frag_spv;
      tmp.linked_frag_spirv_bytes = remapped_frag_bytes;
      remapped_frag_spv = NULL;
    }
    tmp.has_frag = true;
    snprintf(tmp.frag_entry, sizeof(tmp.frag_entry), "%s", fspv.entry_name[0] ? fspv.entry_name : "main");
    tmp.frag_spv = fspv;
    tmp.frag_is_binary = frag_spec->is_binary;
  }

  if (!create_stage_dsl(w, tmp.has_frag ? &tmp.frag_spv : NULL, 1u, VK_SHADER_STAGE_FRAGMENT_BIT,
                        true, &tmp.ds_layouts[1], &tmp.ds_is_push[1]) ||
      !create_stage_dsl(w, &tmp.vtx_spv, 0u, VK_SHADER_STAGE_VERTEX_BIT,
                        !tmp.ds_is_push[1], &tmp.ds_layouts[0], &tmp.ds_is_push[0])) {
    goto fail_rpso;
  }

  if (frag_spec && frag_spec->immediate_size > 0u) goto fail_rpso;
  if (vtx_spec->immediate_size > 0u) {
    if ((tmp.has_frag && tmp.frag_spv.has_push_constants) ||
        vtx_spec->immediate_size > w->props.limits.maxPushConstantsSize ||
        (vtx_spec->immediate_size & 3u) != 0u) {
      goto fail_rpso;
    }
    tmp.vtx_immediate_slot = vtx_spec->immediate_slot;
    tmp.vtx_immediate_size = vtx_spec->immediate_size;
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
  if (vkCreatePipelineLayout(w->device, &plci, NULL, &tmp.pipe_layout) != VK_SUCCESS) goto fail_rpso;

  if (vtx_spec->payload && vtx_spec->payload_len > 0) {
    if (!rst_parse_func_consts(vtx_spec->payload, vtx_spec->payload_len, NULL, 0, &tmp.vtx_consts,
                               &tmp.vtx_num_consts)) {
      goto fail_rpso;
    }
  }
  if (frag_spec && frag_spec->payload && frag_spec->payload_len > 0) {
    if (!rst_parse_func_consts(frag_spec->payload, frag_spec->payload_len, NULL, 0, &tmp.frag_consts,
                               &tmp.frag_num_consts)) {
      goto fail_rpso;
    }
  }

  if (tmp.has_frag && tmp.frag_spv.input_att_mask != 0u && !w->has_dynamic_rendering_local_read) {
    tmp.compat_render_pass = create_fbfetch_render_pass(
        w, tmp.color_count, tmp.color_formats, NULL, NULL, tmp.depth_format,
        VK_ATTACHMENT_LOAD_OP_LOAD, VK_ATTACHMENT_STORE_OP_STORE, tmp.stencil_format,
        VK_ATTACHMENT_LOAD_OP_LOAD, VK_ATTACHMENT_STORE_OP_STORE, tmp.sample_count);
    if (tmp.compat_render_pass == VK_NULL_HANDLE) goto fail_rpso;
  }

  if (!vtx_needs_sfmt && !frag_needs_sfmt && w->enable_header_spec && frag_spec &&
      frag_spec->spirv && frag_spec->spirv_bytes >= 20u) {
    const uint32_t *hspec_src = remapped_frag_spv ? remapped_frag_spv : frag_spec->spirv;
    size_t hspec_bytes = remapped_frag_spv ? remapped_frag_bytes : frag_spec->spirv_bytes;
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
                frag_spec->name[0] ? frag_spec->name : tmp.frag_entry,
                tmp.header_spec.num_entries, tmp.header_spec.binding_mask);
      } else {
        memset(&tmp.header_spec, 0, sizeof(tmp.header_spec));
      }
      free(spec_words);
    }
  }
  free(remapped_frag_spv);
  remapped_frag_spv = NULL;

  bool init_legacy = (tmp.compat_render_pass != VK_NULL_HANDLE);
  if (!tmp.has_header_spec && !vtx_needs_sfmt && !frag_needs_sfmt) {
    VkPipeline init_pipe = create_vk_render_pipeline_variant(
        w, &tmp, tmp.default_topo_class, 0u, 0u, tmp.compat_render_pass);
    if (init_pipe == VK_NULL_HANDLE) goto fail_rpso;
    if (!rpso_push_variant(&tmp, tmp.default_topo_class, 0u, 0u, init_legacy, init_pipe)) {
      vkDestroyPipeline(w->device, init_pipe, NULL);
      goto fail_rpso;
    }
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
      goto fail_rpso;
    }
    w->render_pipelines = nrp;
    w->render_pipelines_cap = ncap;
  }

  tmp.desc_payload = malloc(in_len);
  if (!tmp.desc_payload) goto fail_rpso;
  memcpy(tmp.desc_payload, in_payload, in_len);
  tmp.desc_len = in_len;

  tmp.vtx_spec = fn_spec_retain(vtx_spec);
  if (!tmp.vtx_spec) goto fail_rpso;
  if (frag_spec) {
    tmp.frag_spec = fn_spec_retain(frag_spec);
    if (!tmp.frag_spec) {
      fn_spec_release(w, tmp.vtx_spec);
      tmp.vtx_spec = NULL;
      goto fail_rpso;
    }
  }
  tmp.active = true;
  tmp.handle = handle;
  tmp.internal_id = ++w->next_rpso_internal_id;
  if (tmp.internal_id == 0ULL) tmp.internal_id = ++w->next_rpso_internal_id;
  tmp.init_state = VK_PIPE_STATE_READY;
  tmp.client_id = cid;
  w->render_pipelines[idx] = tmp;
  return true;

fail_rpso:
  free(remapped_frag_spv);
  free(tmp.linked_frag_spirv);
  free(tmp.desc_payload);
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
  free(tmp.vtx_consts);
  free(tmp.frag_consts);
  if (tmp.compat_render_pass) vkDestroyRenderPass(w->device, tmp.compat_render_pass, NULL);
  if (tmp.pipe_layout) vkDestroyPipelineLayout(w->device, tmp.pipe_layout, NULL);
  if (tmp.ds_layouts[0]) vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[0], NULL);
  if (tmp.ds_layouts[1]) vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[1], NULL);
  if (tmp.spec_frag_shader) vkDestroyShaderModule(w->device, tmp.spec_frag_shader, NULL);
  if (tmp.frag_shader) vkDestroyShaderModule(w->device, tmp.frag_shader, NULL);
  if (tmp.vtx_shader) vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
  return false;
}

static bool handle_vmm_restore_sections(worker_t *w,
                                        const struct kmtl_req_hdr *req,
                                        const kmst_header_t *hdr,
                                        const rst_sec_t *secs,
                                        uint32_t nsecs,
                                        uint32_t out_cap) {
  uint32_t target_slot = (uint32_t)req->arg0;
  bool filter_slot = (req->arg0 != UINT64_MAX);

  /* Reset worker cleanly before restoring handles & reserving exact SHM spans. */
  if (!reset_all(w)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "failed to reset worker prior to restore", out_cap);
    return false;
  }
  kmtl_shm_destroy(&w->shm_alloc);
  if (!kmtl_shm_init(&w->shm_alloc, w->shm_size)) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed to re-init SHM allocator", out_cap);
  }
  w->used_bytes = 0;
  w->private_buf_vram_bytes = 0;
  w->next_handle = hdr->next_handle ? hdr->next_handle : 1u;

  /* Temporary restore tables (freed before return on both success and failure). */
  rst_spv_t *spv_cache = NULL;
  size_t spv_cnt = 0, spv_cap = 0;
  rst_sha_map_t spv_map = {0};
  rst_sha_map_t seen_spv_map = {0};
  rst_pair_map_t bmeta_map = {0};
  size_t bmeta_cnt = 0;
  vk_lib_blob_t **lib_blobs = NULL;
  size_t lib_blob_cnt = 0, lib_blob_cap = 0;
  rst_sha_map_t lib_map = {0};
  vk_fn_spec_t **fn_specs = NULL;
  size_t fn_spec_cnt = 0, fn_spec_cap = 0;
  rst_sha_map_t fn_map = {0};
  rst_det_t *dets = NULL;
  size_t det_cnt = 0, det_cap = 0;
  rst_pair_map_t det_map = {0};
  typedef struct {
    uint8_t token[KMTL_IOSURFACE_TOKEN_LEN];
    uint32_t usage, pixel_format, texture_type, width, height, depth;
    uint32_t mip_levels, array_length, base_level, level_count, base_slice, slice_count;
  } vk_rst_igrant_t;
  vk_rst_igrant_t *igrants = NULL;
  size_t igrant_cnt = 0u, igrant_cap = 0u;
  rst_pair_map_t cid_counts = {0};
  rst_pair_map_t qslot_map = {0};
  rst_u64_set_t used_handles = {0};

  bool ok = true;
  bool gpu_fatal = false;
  uint64_t restored_objs = 0;
  uint64_t spv_hits = 0;
  size_t unauth_spv_skipped = 0u;
  uint64_t max_handle = 0;
  uint64_t max_buf_handle = 0;
  uint64_t zero_bytes_restored = 0ULL;
  uint64_t max_zero_bytes = (w->max_vram_bytes > (256ULL << 20)) ? w->max_vram_bytes : (256ULL << 20);
  char err_msg[512] = "checkpoint restore failed";

  /* Pass 0: auxiliary Vulkan metadata (slot next_handle, buffer shm_len, SPIR-V cache, IOSurface grants). */
  for (uint32_t si = 0; si < nsecs && ok; si++) {
    if (secs[si].type != KMST_SEC_VK_SLOT_NEXT &&
        secs[si].type != KMST_SEC_VK_BUF_META &&
        secs[si].type != KMST_SEC_VK_SPIRV &&
        secs[si].type != KMST_SEC_IOSURF_GRANTS) {
      continue;
    }
    if ((secs[si].len > 0u && !secs[si].data) || secs[si].len > (uint64_t)SIZE_MAX) { ok = false; break; }
    kmst_rd_t r;
    kmst_rd_init(&r, secs[si].data, (size_t)secs[si].len);
    if (secs[si].type == KMST_SEC_VK_SLOT_NEXT) {
      if (secs[si].count > KMST_MAX_RESTORE_TABLE) { ok = false; break; }
      for (uint32_t k = 0; k < secs[si].count; k++) {
        uint32_t sid = 0;
        uint64_t nh = 0;
        if (!kmst_r_u32(&r, &sid) || !kmst_r_u64(&r, &nh) || nh == UINT64_MAX) { ok = false; break; }
        if ((!filter_slot || sid == target_slot) && nh > w->next_handle) {
          w->next_handle = nh;
        }
      }
      if (ok && r.pos != r.len) ok = false;
    } else if (secs[si].type == KMST_SEC_VK_BUF_META) {
      if (secs[si].count > KMST_MAX_RESTORE_TABLE) { ok = false; break; }
      for (uint32_t k = 0; k < secs[si].count; k++) {
        uint64_t bh = 0, slen = 0;
        uint32_t cid = 0;
        if (!kmst_r_u64(&r, &bh) || !kmst_r_u32(&r, &cid) || !kmst_r_u64(&r, &slen)) {
          ok = false; break;
        }
        if (bmeta_cnt >= KMST_MAX_RESTORE_TABLE) { ok = false; break; }
        if (!rst_pair_map_put(&bmeta_map, bh, (uint64_t)cid, slen, false)) {
          snprintf(err_msg, sizeof(err_msg), "duplicate or invalid KMST buffer metadata entry");
          ok = false; break;
        }
        bmeta_cnt++;
      }
      if (ok && r.pos != r.len) ok = false;
    } else if (secs[si].type == KMST_SEC_IOSURF_GRANTS) {
      if (secs[si].count > KMST_MAX_RESTORE_TABLE) { ok = false; break; }
      for (uint32_t k = 0u; k < secs[si].count; k++) {
        vk_rst_igrant_t g;
        memset(&g, 0, sizeof(g));
        if (!kmst_r_bytes(&r, g.token, sizeof(g.token)) ||
            !kmst_r_u32(&r, &g.usage) || !kmst_r_u32(&r, &g.pixel_format) ||
            !kmst_r_u32(&r, &g.texture_type) || !kmst_r_u32(&r, &g.width) ||
            !kmst_r_u32(&r, &g.height) || !kmst_r_u32(&r, &g.depth) ||
            !kmst_r_u32(&r, &g.mip_levels) || !kmst_r_u32(&r, &g.array_length) ||
            !kmst_r_u32(&r, &g.base_level) || !kmst_r_u32(&r, &g.level_count) ||
            !kmst_r_u32(&r, &g.base_slice) || !kmst_r_u32(&r, &g.slice_count)) {
          ok = false; break;
        }
        if (igrant_cnt == igrant_cap) {
          size_t ncap = 0u;
          vk_rst_igrant_t *ng = (vk_rst_igrant_t *)safe_grow_array(
              igrants, igrant_cap, 16u, sizeof(*ng), &ncap, false);
          if (!ng) { ok = false; break; }
          igrants = ng;
          igrant_cap = ncap;
        }
        igrants[igrant_cnt++] = g;
      }
      if (ok && r.pos != r.len) ok = false;
    } else if (secs[si].type == KMST_SEC_VK_SPIRV) {
      if (secs[si].count > KMST_MAX_RESTORE_TABLE) { ok = false; break; }
      for (uint32_t k = 0; k < secs[si].count; k++) {
        rst_spv_t ent;
        memset(&ent, 0, sizeof(ent));
        uint8_t is_bin = 0;
        uint64_t slen = 0;
        if (!kmst_r_bytes(&r, ent.sha256, KMST_SHA256_LEN) ||
            !kmst_r_bytes(&r, ent.spv_mac, KMST_SHA256_LEN) ||
            !kmst_r_u32(&r, &ent.fn_type) ||
            !kmst_r_u8(&r, &is_bin) || is_bin > 1u ||
            !kmst_r_u32(&r, &ent.binding_mask) ||
            (ent.binding_mask & ~KMTL_VALID_BUF_SLOT_MASK) != 0u ||
            !kmst_r_u32(&r, &ent.readonly_mask) ||
            !kmst_r_u64(&r, &slen) ||
            slen < 20u || (slen & 3u) != 0 ||
            slen > KIDO_VK_MAX_SPIRV_BYTES || slen > KIDO_AIR2_MAX_SPIRV_BYTES ||
            !kmst_r_slice(&r, (size_t)slen, &ent.spirv)) {
          snprintf(err_msg, sizeof(err_msg), "malformed KMST SPIR-V cache record");
          ok = false; break;
        }
        if (rst_sha_map_find(&seen_spv_map, ent.sha256, NULL)) {
          snprintf(err_msg, sizeof(err_msg), "duplicate KMST SPIR-V cache entry");
          ok = false; break;
        }
        if (!rst_sha_map_put(&seen_spv_map, ent.sha256, (size_t)k)) { ok = false; break; }
        uint8_t expected_mac[KMST_SHA256_LEN];
        kmst_compute_spirv_mac(w->kmst_hmac_key, ent.sha256, ent.fn_type, is_bin,
                               ent.binding_mask, ent.readonly_mask, ent.spirv, (size_t)slen,
                               expected_mac);
        bool mac_ok = kmst_ct_eq(expected_mac, ent.spv_mac, KMST_SHA256_LEN);
        if (!mac_ok) {
          if (w->kmst_hmac_key_external) {
            snprintf(err_msg, sizeof(err_msg), "KMST SPIR-V HMAC mismatch");
            ok = false; break;
          }
          if (!w->unsafe_trust_unkeyed_kmst_spirv) {
            unauth_spv_skipped++;
            continue;
          }
        }
        uint32_t *aligned_spv = malloc((size_t)slen);
        if (!aligned_spv) { ok = false; break; }
        memcpy(aligned_spv, ent.spirv, (size_t)slen);
        kido_spv_info_t spv_info;
        memset(&spv_info, 0, sizeof(spv_info));
        bool valid_spv = kido_spirv_reflect(aligned_spv, (size_t)slen, &spv_info);
        free(aligned_spv);
        if (!valid_spv || spv_info.mtl_fn_type == KMTL_FN_TYPE_UNKNOWN ||
            spv_info.mtl_fn_type != ent.fn_type ||
            (!w->has_graphics && spv_info.mtl_fn_type != KMTL_FN_TYPE_KERNEL)) {
          snprintf(err_msg, sizeof(err_msg), "KMST SPIR-V module failed validation");
          ok = false; break;
        }
        ent.is_binary = (is_bin != 0u);
        ent.spirv_bytes = (size_t)slen;
        if (spv_cnt >= KMST_MAX_RESTORE_TABLE) { ok = false; break; }
        if (spv_cnt == spv_cap) {
          size_t ncap = 0u;
          rst_spv_t *ns = (rst_spv_t *)safe_grow_array(
              spv_cache, spv_cap, 32u, sizeof(*ns), &ncap, false);
          if (!ns) { ok = false; break; }
          spv_cache = ns;
          spv_cap = ncap;
        }
        if (!rst_sha_map_put(&spv_map, ent.sha256, spv_cnt)) { ok = false; break; }
        spv_cache[spv_cnt++] = ent;
      }
      if (ok && r.pos != r.len) ok = false;
    }
  }

  /* Pass 1: Clients + Completion Pages. */
  for (uint32_t si = 0; si < nsecs && ok; si++) {
    if (secs[si].type != KMST_SEC_CLIENTS) continue;
    if ((secs[si].len > 0u && !secs[si].data) || secs[si].len > (uint64_t)SIZE_MAX) { ok = false; break; }
    kmst_rd_t r;
    kmst_rd_init(&r, secs[si].data, (size_t)secs[si].len);
    for (uint32_t k = 0; k < secs[si].count; k++) {
      uint32_t cid = 0, sid = 0, sgen = 0, cflags = 0;
      uint64_t stok = 0;
      if (!kmst_r_u32(&r, &cid) || !kmst_r_u32(&r, &sid) || !kmst_r_u32(&r, &sgen) ||
          !kmst_r_u32(&r, &cflags) || !kmst_r_u64(&r, &stok)) {
        ok = false; break;
      }
      uint64_t comp_off = 0, comp_len = 0, comp_mask = 0;
      uint32_t comp_cnt = 0;
      uint32_t comp_gen[KMTL_MAX_COMPLETION_SLOTS] = {0};
      bool has_cp = (cflags & 8u) != 0u;
      if (has_cp) {
        if (!kmst_r_u64(&r, &comp_off) || !kmst_r_u64(&r, &comp_len) ||
            !kmst_r_u32(&r, &comp_cnt) || !kmst_r_u64(&r, &comp_mask) ||
            !kmst_r_bytes(&r, comp_gen, sizeof(comp_gen))) {
          ok = false; break;
        }
      }
      if ((cflags & 1u) != 0u) continue; /* removed client */
      if (filter_slot && sid != target_slot) continue;
      if (cid == 0) continue;
      if (restored_objs >= KMST_MAX_RESTORE_OBJS) {
        snprintf(err_msg, sizeof(err_msg), "restored object count exceeds limit");
        ok = false;
        break;
      }
      if (has_client(w, cid)) {
        snprintf(err_msg, sizeof(err_msg), "duplicate client id on restore");
        ok = false;
        break;
      }

      bool quota_hit = false;
      vk_client_t *slot = alloc_client_slot(w, cid, &quota_hit);
      if (!slot) {
        snprintf(err_msg, sizeof(err_msg), "%s",
                 quota_hit ? "restored clients exceed --max-clients quota" : "host OOM restoring client");
        ok = false;
        break;
      }
      slot->client_caps = ((cflags & 32u) ? KMTL_CLIENT_CAP_SHARED_OVERFLOW : 0ULL) |
                          ((cflags & 64u) ? KMTL_CLIENT_CAP_GUEST_DMABUF : 0ULL);
      if (has_cp) {
        uint64_t comp_align = (uint64_t)_Alignof(struct kmtl_queue_completion);
        uint64_t min_comp = (uint64_t)comp_cnt * (uint64_t)sizeof(struct kmtl_queue_completion);
        if (comp_len == 0 || comp_off > w->shm_size || comp_len > w->shm_size - comp_off ||
            comp_cnt == 0 || comp_cnt > KMTL_MAX_COMPLETION_SLOTS ||
            min_comp > comp_len || (comp_off & (comp_align - 1ULL)) != 0ULL ||
            !vram_budget_allows(w, comp_len) ||
            !kmtl_shm_reserve(&w->shm_alloc, comp_off, comp_len)) {
          snprintf(err_msg, sizeof(err_msg), "invalid completion page SHM range on restore");
          ok = false;
          break;
        }
        slot->comp_shm_off = comp_off;
        slot->comp_len = comp_len;
        slot->comp_slot_count = comp_cnt;
        slot->comp_used_mask = comp_mask;
        memcpy(slot->comp_slot_gen, comp_gen, sizeof(comp_gen));
        w->used_bytes += comp_len;
#if defined(__aarch64__)
        if (!w->profile.dma_coherent && w->shm_base) {
          arm64_flush_poc_parallel(w, w->shm_base + comp_off, (size_t)comp_len, true);
        }
#endif
      }
      restored_objs++;
    }
    if (ok && r.pos != r.len) ok = false;
  }

  /* Pass 2: Library Blobs. */
  for (uint32_t si = 0; si < nsecs && ok; si++) {
    if (secs[si].type != KMST_SEC_LIB_BLOBS) continue;
    if (secs[si].count > KMST_MAX_RESTORE_TABLE ||
        (secs[si].len > 0u && !secs[si].data) ||
        secs[si].len > (uint64_t)SIZE_MAX) {
      ok = false; break;
    }
    kmst_rd_t r;
    kmst_rd_init(&r, secs[si].data, (size_t)secs[si].len);
    for (uint32_t k = 0; k < secs[si].count; k++) {
      uint8_t sha[KMST_SHA256_LEN];
      uint32_t kind = 0;
      uint64_t plen = 0;
      const uint8_t *pdata = NULL;
      if (!kmst_r_bytes(&r, sha, KMST_SHA256_LEN) || !kmst_r_u32(&r, &kind) ||
          (kind != KMST_LIB_SOURCE && kind != KMST_LIB_DATA) ||
          !kmst_r_u64(&r, &plen) || plen > KIDO_METALLIB_MAX_BYTES ||
          !kmst_r_slice(&r, (size_t)plen, &pdata)) {
        ok = false; break;
      }
      if (rst_sha_map_find(&lib_map, sha, NULL)) {
        uint8_t chk_sha[KMST_SHA256_LEN];
        kmst_sha256_tagged(kind, pdata, (size_t)plen, chk_sha);
        if (memcmp(chk_sha, sha, KMST_SHA256_LEN) != 0) {
          snprintf(err_msg, sizeof(err_msg), "KMST library blob SHA-256 mismatch");
          ok = false; break;
        }
        continue;
      }
      if (lib_blob_cnt >= KMST_MAX_RESTORE_TABLE) { ok = false; break; }
      vk_lib_blob_t *b = lib_blob_create(w, kind, pdata, (size_t)plen);
      if (!b) { ok = false; break; }
      if (memcmp(b->sha256, sha, KMST_SHA256_LEN) != 0) {
        lib_blob_release(w, b);
        snprintf(err_msg, sizeof(err_msg), "KMST library blob SHA-256 mismatch");
        ok = false; break;
      }
      if (lib_blob_cnt == lib_blob_cap) {
        size_t ncap = 0u;
        vk_lib_blob_t **nl = (vk_lib_blob_t **)safe_grow_array(
            lib_blobs, lib_blob_cap, 16u, sizeof(*nl), &ncap, false);
        if (!nl) { lib_blob_release(w, b); ok = false; break; }
        lib_blobs = nl;
        lib_blob_cap = ncap;
      }
      if (!rst_sha_map_put(&lib_map, b->sha256, lib_blob_cnt)) {
        lib_blob_release(w, b);
        ok = false; break;
      }
      lib_blobs[lib_blob_cnt++] = b;
    }
    if (ok && r.pos != r.len) ok = false;
  }
  if (ok && unauth_spv_skipped > 0u && lib_blob_cnt == 0u) {
    snprintf(err_msg, sizeof(err_msg), "unauthenticated KMST SPIR-V cache rejected without library blobs");
    ok = false;
  }

  /* Pass 3: Function Specs (attach cached SPIR-V or recompile via air2 on miss). */
  for (uint32_t si = 0; si < nsecs && ok; si++) {
    if (secs[si].type != KMST_SEC_FN_SPECS) continue;
    if (secs[si].count > KMST_MAX_RESTORE_TABLE ||
        (secs[si].len > 0u && !secs[si].data) ||
        secs[si].len > (uint64_t)SIZE_MAX) {
      ok = false; break;
    }
    kmst_rd_t r;
    kmst_rd_init(&r, secs[si].data, (size_t)secs[si].len);
    for (uint32_t k = 0; k < secs[si].count; k++) {
      uint8_t fsha[KMST_SHA256_LEN], lsha[KMST_SHA256_LEN];
      char fname[KMTL_MAX_FN_NAME_LEN + 1u];
      uint64_t plen = 0;
      const uint8_t *pdata = NULL;
      if (!kmst_r_bytes(&r, fsha, KMST_SHA256_LEN) ||
          !kmst_r_bytes(&r, lsha, KMST_SHA256_LEN) ||
          !kmst_r_str_copy(&r, fname, sizeof(fname)) ||
          !kmst_r_u64(&r, &plen) || plen > KMTL_MAX_IN_PAYLOAD ||
          !kmst_r_slice(&r, (size_t)plen, &pdata)) {
        ok = false; break;
      }
      if (rst_sha_map_find(&fn_map, fsha, NULL)) {
        kmst_sha256_ctx_t hctx;
        uint32_t tag = 0x10u;
        uint8_t chk_sha[KMST_SHA256_LEN];
        kmst_sha256_init(&hctx);
        kmst_sha256_update(&hctx, &tag, sizeof(tag));
        kmst_sha256_update(&hctx, lsha, KMST_SHA256_LEN);
        if (pdata && plen > 0) kmst_sha256_update(&hctx, pdata, (size_t)plen);
        kmst_sha256_final(&hctx, chk_sha);
        if (memcmp(chk_sha, fsha, KMST_SHA256_LEN) != 0) {
          snprintf(err_msg, sizeof(err_msg), "KMST function spec SHA-256 mismatch");
          ok = false; break;
        }
        continue;
      }
      if (fn_spec_cnt >= KMST_MAX_RESTORE_TABLE) { ok = false; break; }
      vk_lib_blob_t *lblob = NULL;
      size_t li = 0;
      if (rst_sha_map_find(&lib_map, lsha, &li)) lblob = lib_blobs[li];
      const rst_spv_t *cached = NULL;
      size_t ci = 0;
      if (rst_sha_map_find(&spv_map, fsha, &ci)) cached = &spv_cache[ci];

      vk_fn_spec_t *spec = NULL;
      if (cached) {
        uint32_t *tmp_spv = NULL;
        uint32_t *dp_spv = NULL;
        const uint32_t *spv_ptr = NULL;
        size_t spv_len = cached->spirv_bytes;
        if (((uintptr_t)cached->spirv & 3u) != 0u) {
          tmp_spv = malloc(cached->spirv_bytes);
          if (!tmp_spv) { ok = false; break; }
          memcpy(tmp_spv, cached->spirv, cached->spirv_bytes);
          spv_ptr = tmp_spv;
        } else {
          spv_ptr = (const uint32_t *)(const void *)cached->spirv;
        }
        if (kido_vk_spv_uses_draw_params(spv_ptr, spv_len)) {
          if (!w->has_shader_draw_parameters) {
            free(tmp_spv);
            snprintf(err_msg, sizeof(err_msg),
                     "restored shader uses DrawParameters unsupported on this GPU");
            ok = false;
            break;
          }
          size_t dp_len = 0u;
          if (kido_vk_spv_ensure_draw_params_cap(spv_ptr, spv_len, &dp_spv, &dp_len)) {
            spv_ptr = dp_spv;
            spv_len = dp_len;
          }
        }
        spec = fn_spec_create(w, lblob, lsha, fname, pdata, (size_t)plen, cached->fn_type,
                              cached->is_binary, cached->binding_mask, cached->readonly_mask,
                              0u, 0u, spv_ptr, spv_len);
        free(dp_spv);
        free(tmp_spv);
        if (!spec) { ok = false; break; }
        if (memcmp(spec->sha256, fsha, KMST_SHA256_LEN) != 0) {
          fn_spec_release(w, spec);
          snprintf(err_msg, sizeof(err_msg), "KMST function spec SHA-256 mismatch");
          ok = false; break;
        }
        spv_hits++;
      } else {
        spec = fn_spec_create(w, lblob, lsha, fname, pdata, (size_t)plen, KMTL_FN_TYPE_KERNEL,
                              false, 0u, 0u, 0u, 0u, NULL, 0u);
        if (!spec) { ok = false; break; }
        if (memcmp(spec->sha256, fsha, KMST_SHA256_LEN) != 0) {
          fn_spec_release(w, spec);
          snprintf(err_msg, sizeof(err_msg), "KMST function spec SHA-256 mismatch");
          ok = false; break;
        }
        if (!rst_compile_fn_spec_fallback(w, spec, err_msg, sizeof(err_msg))) {
          fn_spec_release(w, spec);
          ok = false;
          break;
        }
      }
      if (fn_spec_cnt == fn_spec_cap) {
        size_t ncap = 0u;
        vk_fn_spec_t **nf = (vk_fn_spec_t **)safe_grow_array(
            fn_specs, fn_spec_cap, 32u, sizeof(*nf), &ncap, false);
        if (!nf) { fn_spec_release(w, spec); ok = false; break; }
        fn_specs = nf;
        fn_spec_cap = ncap;
      }
      if (!rst_sha_map_put(&fn_map, spec->sha256, fn_spec_cnt)) {
        fn_spec_release(w, spec);
        ok = false; break;
      }
      fn_specs[fn_spec_cnt++] = spec;
    }
    if (ok && r.pos != r.len) ok = false;
  }

  /* Pass 4: Live Libraries, Functions, Compute PSOs, Queues, Buffers, Textures, Samplers, DS,
   * Render PSOs, Surfaces, Events, Display, and IOSurfaces. */
  const uint32_t pass_order[] = {
      KMST_SEC_LIBRARIES,
      KMST_SEC_FUNCTIONS,
      KMST_SEC_COMPUTE_PSOS,
      KMST_SEC_QUEUES,
      KMST_SEC_BUFFERS,
      KMST_SEC_TEXTURES,
      KMST_SEC_SAMPLERS,
      KMST_SEC_DEPTH_STENC,
      KMST_SEC_RENDER_PSOS,
      KMST_SEC_DISPLAY,
      KMST_SEC_SURFACES,
      KMST_SEC_EVENTS,
      KMST_SEC_IOSURFACES,
  };
  for (size_t pi = 0; pi < sizeof(pass_order) / sizeof(pass_order[0]) && ok; pi++) {
    uint32_t want_type = pass_order[pi];
    for (uint32_t si = 0; si < nsecs && ok; si++) {
      if (secs[si].type != want_type) continue;
      bool use_sr = rst_sec_is_streamed(want_type);
      kmst_rd_t r;
      memset(&r, 0, sizeof(r));
      rst_stream_rd_t sr;
      memset(&sr, 0, sizeof(sr));
      if (use_sr) {
        rst_sr_init_sec(&sr, &secs[si]);
      } else {
        if ((secs[si].len > 0u && !secs[si].data) || secs[si].len > (uint64_t)SIZE_MAX) { ok = false; break; }
        kmst_rd_init(&r, secs[si].data, (size_t)secs[si].len);
      }

      if (want_type == KMST_SEC_LIBRARIES) {
        for (uint32_t k = 0; k < secs[si].count; k++) {
          uint64_t h = 0;
          uint32_t cid = 0;
          uint8_t sha[KMST_SHA256_LEN];
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_bytes(&r, sha, KMST_SHA256_LEN)) {
            ok = false; break;
          }
          if (!has_client(w, cid)) continue;
          if (restored_objs >= KMST_MAX_RESTORE_OBJS || !rst_u64_set_insert(&used_handles, h)) {
            snprintf(err_msg, sizeof(err_msg), "invalid or duplicate library handle on restore");
            ok = false; break;
          }
          if (!rst_pair_map_inc_capped(&cid_counts, (uint64_t)cid, (uint64_t)want_type,
                                       w->max_libs_per_client)) {
            snprintf(err_msg, sizeof(err_msg), "restored libraries exceed quota");
            ok = false; break;
          }
          vk_lib_blob_t *lblob = NULL;
          size_t li = 0;
          if (rst_sha_map_find(&lib_map, sha, &li)) lblob = lib_blobs[li];
          if (!rst_restore_library(w, h, cid, lblob)) { ok = false; break; }
          if (h > max_handle) max_handle = h;
          restored_objs++;
        }
      } else if (want_type == KMST_SEC_FUNCTIONS) {
        for (uint32_t k = 0; k < secs[si].count; k++) {
          uint64_t h = 0;
          uint32_t cid = 0;
          uint8_t sha[KMST_SHA256_LEN];
          char dname[256];
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) ||
              !kmst_r_bytes(&r, sha, KMST_SHA256_LEN) || !kmst_r_str_copy(&r, dname, sizeof(dname))) {
            ok = false; break;
          }
          if (!has_client(w, cid)) continue;
          if (restored_objs >= KMST_MAX_RESTORE_OBJS || !rst_u64_set_insert(&used_handles, h)) {
            snprintf(err_msg, sizeof(err_msg), "invalid or duplicate function handle on restore");
            ok = false; break;
          }
          if (!rst_pair_map_inc_capped(&cid_counts, (uint64_t)cid, (uint64_t)want_type,
                                       w->max_fns_per_client)) {
            snprintf(err_msg, sizeof(err_msg), "restored functions exceed quota");
            ok = false; break;
          }
          vk_fn_spec_t *spec = NULL;
          size_t fi = 0;
          if (rst_sha_map_find(&fn_map, sha, &fi)) spec = fn_specs[fi];
          if (!rst_restore_function(w, h, cid, spec)) { ok = false; break; }
          if (h > max_handle) max_handle = h;
          restored_objs++;
        }
      } else if (want_type == KMST_SEC_COMPUTE_PSOS) {
        for (uint32_t k = 0; k < secs[si].count; k++) {
          uint64_t h = 0, max_tg = 0, flags = 0;
          uint32_t cid = 0;
          uint8_t sha[KMST_SHA256_LEN];
          char dname[256];
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) ||
              !kmst_r_bytes(&r, sha, KMST_SHA256_LEN) ||
              !kmst_r_u64(&r, &max_tg) || !kmst_r_u64(&r, &flags) ||
              !kmst_r_str_copy(&r, dname, sizeof(dname))) {
            ok = false; break;
          }
          if (!has_client(w, cid)) continue;
          if (restored_objs >= KMST_MAX_RESTORE_OBJS || !rst_u64_set_insert(&used_handles, h)) {
            snprintf(err_msg, sizeof(err_msg), "invalid or duplicate compute PSO handle on restore");
            ok = false; break;
          }
          if (!rst_pair_map_inc_capped(&cid_counts, (uint64_t)cid, (uint64_t)want_type,
                                       w->max_psos_per_client)) {
            snprintf(err_msg, sizeof(err_msg), "restored compute PSOs exceed quota");
            ok = false; break;
          }
          vk_fn_spec_t *spec = NULL;
          size_t fi = 0;
          if (rst_sha_map_find(&fn_map, sha, &fi)) spec = fn_specs[fi];
          if (!rst_restore_compute_pso(w, h, cid, spec, max_tg, flags)) { ok = false; break; }
          if (h > max_handle) max_handle = h;
          restored_objs++;
        }
      } else if (want_type == KMST_SEC_QUEUES) {
        for (uint32_t k = 0; k < secs[si].count; k++) {
          uint64_t h = 0, sub = 0, comp = 0, ferr = 0, lstart = 0, lend = 0;
          uint32_t cid = 0, csidx = 0, cgen = 0, ecnt = 0;
          vk_seq_timing_t timings[64];
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) ||
              !kmst_r_u32(&r, &csidx) || !kmst_r_u32(&r, &cgen) ||
              !kmst_r_u64(&r, &sub) || !kmst_r_u64(&r, &comp) || !kmst_r_u64(&r, &ferr) ||
              !kmst_r_u64(&r, &lstart) || !kmst_r_u64(&r, &lend) ||
              !kmst_r_bytes(&r, timings, sizeof(timings)) || !kmst_r_u32(&r, &ecnt) || ecnt > 64u) {
            ok = false; break;
          }
          for (uint32_t ei = 0; ei < ecnt; ei++) {
            uint64_t eseq = 0;
            char emsg[256];
            if (!kmst_r_u64(&r, &eseq) || !kmst_r_str_copy(&r, emsg, sizeof(emsg))) {
              ok = false; break;
            }
          }
          if (!ok) break;
          vk_client_t *cl = find_client(w, cid);
          if (!cl) continue;
          if (restored_objs >= KMST_MAX_RESTORE_OBJS || !rst_u64_set_insert(&used_handles, h)) {
            snprintf(err_msg, sizeof(err_msg), "invalid or duplicate command queue handle on restore");
            ok = false; break;
          }
          if (!rst_pair_map_inc_capped(&cid_counts, (uint64_t)cid, (uint64_t)want_type,
                                       w->max_queues_per_client)) {
            snprintf(err_msg, sizeof(err_msg), "restored command queues exceed quota");
            ok = false; break;
          }
          if (csidx > 0u && csidx > cl->comp_slot_count) {
            snprintf(err_msg, sizeof(err_msg), "invalid completion slot index on restore");
            ok = false; break;
          }
          if (csidx > 0u &&
              !rst_pair_map_put(&qslot_map, (uint64_t)cid, (uint64_t)csidx, 1ULL, false)) {
            snprintf(err_msg, sizeof(err_msg), "duplicate completion slot index on restore");
            ok = false; break;
          }
          size_t qidx = w->queues_cap;
          for (size_t qj = 0; qj < w->queues_cap; qj++) {
            if (!w->queues[qj].active) { qidx = qj; break; }
          }
          if (qidx == w->queues_cap) {
            size_t ncap = 0u;
            vk_queue_t *nq = (vk_queue_t *)safe_grow_array(
                w->queues, w->queues_cap, 32u, sizeof(*nq), &ncap, true);
            if (!nq) { ok = false; break; }
            w->queues = nq;
            w->queues_cap = ncap;
          }
          vk_queue_t *q = &w->queues[qidx];
          memset(q, 0, sizeof(*q));
          q->active = true;
          q->handle = h;
          q->client_id = cid;
          q->submitted_seq = sub;
          q->completed_seq = comp;
          q->published_seq = comp;
          q->last_start_ns = lstart;
          q->last_end_ns = lend;
          q->comp_slot_idx = csidx;
          q->comp_gen = cgen;
          memcpy(q->timings, timings, sizeof(timings));
          if (h > max_handle) max_handle = h;
          restored_objs++;
        }
      } else if (want_type == KMST_SEC_BUFFERS) {
        for (uint32_t k = 0; k < secs[si].count; k++) {
          uint64_t h = 0, ropts = 0, soff = 0, alen = 0, rlen = 0, dlen = 0;
          uint32_t cid = 0, sid = 0, is_priv = 0;
          uint8_t dkind = 0;
          if (!rst_sr_u64(&sr, &h) || !rst_sr_u32(&sr, &cid) || !rst_sr_u32(&sr, &sid) ||
              !rst_sr_u32(&sr, &is_priv) || !rst_sr_u64(&sr, &ropts) ||
              !rst_sr_u64(&sr, &soff) || !rst_sr_u64(&sr, &alen) || !rst_sr_u64(&sr, &rlen) ||
              !rst_sr_u8(&sr, &dkind) || dkind > (uint8_t)KMST_DATA_RAW || !rst_sr_u64(&sr, &dlen) ||
              ((dkind == (uint8_t)KMST_DATA_NONE || dkind == (uint8_t)KMST_DATA_ZERO) &&
               dlen != 0ULL)) {
            ok = false; break;
          }
          const uint8_t *raw = NULL;
          int raw_fd = -1;
          uint64_t raw_fd_off = 0ULL;
          if (dlen > 0ULL && !rst_sr_raw_ref(&sr, dlen, &raw, &raw_fd, &raw_fd_off)) {
            ok = false; break;
          }
          if (!has_client(w, cid)) continue;
          if (filter_slot && sid != target_slot) continue;
          if (restored_objs >= KMST_MAX_RESTORE_OBJS || !rst_u64_set_insert(&used_handles, h)) {
            snprintf(err_msg, sizeof(err_msg), "invalid or duplicate buffer handle on restore");
            ok = false; break;
          }
          if (!rst_pair_map_inc_capped(&cid_counts, (uint64_t)cid, (uint64_t)want_type,
                                       w->max_buffers_per_client)) {
            snprintf(err_msg, sizeof(err_msg), "restored buffers exceed quota");
            ok = false; break;
          }
          if (is_priv != 0u || soff == KMTL_SHM_OFFSET_NONE) {
            if (is_priv == 0u || soff != KMTL_SHM_OFFSET_NONE ||
                !rst_restore_private_buffer(w, h, cid, ropts, alen, rlen, dkind, raw, raw_fd,
                                            raw_fd_off, dlen, &zero_bytes_restored, max_zero_bytes,
                                            &gpu_fatal)) {
              snprintf(err_msg, sizeof(err_msg), "failed restoring private buffer handle %llu",
                       (unsigned long long)h);
              ok = false;
              break;
            }
          } else {
            uint64_t slen = alen;
            uint64_t mlen = 0ULL;
            if (rst_pair_map_find(&bmeta_map, h, (uint64_t)cid, &mlen) && mlen >= alen) {
              slen = mlen;
            }
            if (dkind != (uint8_t)KMST_DATA_NONE || dlen != 0ULL ||
                !rst_restore_buffer(w, h, cid, ropts, soff, alen, rlen, slen)) {
              snprintf(err_msg, sizeof(err_msg), "failed restoring buffer handle %llu",
                       (unsigned long long)h);
              ok = false;
              break;
            }
          }
          if (h > max_handle) max_handle = h;
          if (h > max_buf_handle) max_buf_handle = h;
          restored_objs++;
        }
      } else if (want_type == KMST_SEC_TEXTURES) {
        for (uint32_t k = 0; k < secs[si].count; k++) {
          uint64_t h = 0;
          uint32_t cid = 0, tflags = 0;
          struct kmtl_texture_desc td;
          if (!rst_sr_u64(&sr, &h) || !rst_sr_u32(&sr, &cid) || !rst_sr_u32(&sr, &tflags) ||
              !rst_sr_bytes(&sr, &td, sizeof(td))) {
            ok = false; break;
          }
          bool belongs = has_client(w, cid);
          bool ckpt_sw_bc_decoded = (tflags & KMST_TEX_FLAG_SW_BC_DECODED) != 0u;
          if (!belongs) {
            if (!rst_upload_tex_subimgs(w, &sr, NULL, NULL, false, false, NULL, 0ULL, &gpu_fatal)) {
              ok = false; break;
            }
            continue;
          }
          if ((tflags & KMST_TEX_FLAG_DETACH) != 0u) {
            if (det_cnt >= KMST_MAX_RESTORE_TABLE || restored_objs >= KMST_MAX_RESTORE_OBJS) {
              snprintf(err_msg, sizeof(err_msg), "restored detached textures exceed limit");
              ok = false; break;
            }
            if (!rst_pair_map_inc_capped(&cid_counts, (uint64_t)cid, (uint64_t)want_type,
                                         w->max_textures_per_client)) {
              snprintf(err_msg, sizeof(err_msg), "restored textures exceed quota");
              ok = false; break;
            }
            if (rst_pair_map_find(&det_map, h, (uint64_t)cid, NULL)) {
              snprintf(err_msg, sizeof(err_msg), "duplicate detached texture backing id on restore");
              ok = false; break;
            }
            vk_tex_resolved_t det_res;
            if (!vk_tex_create_root_backing(w, &td, ckpt_sw_bc_decoded, false, &det_res,
                                            NULL, NULL, &gpu_fatal)) {
              ok = false; break;
            }
            if (!rst_upload_tex_subimgs(w, &sr, det_res.backing, &td, ckpt_sw_bc_decoded, true,
                                        &zero_bytes_restored, max_zero_bytes, &gpu_fatal)) {
              if ((!gpu_fatal && !w->aux_gpu_fault) || vkDeviceWaitIdle(w->device) == VK_SUCCESS) {
                backing_release(w, det_res.backing);
              }
              ok = false;
              break;
            }
            if (det_cnt == det_cap) {
              size_t ncap = 0u;
              rst_det_t *nd = (rst_det_t *)safe_grow_array(
                  dets, det_cap, 8u, sizeof(*nd), &ncap, false);
              if (!nd) { backing_release(w, det_res.backing); ok = false; break; }
              dets = nd;
              det_cap = ncap;
            }
            if (!rst_pair_map_put(&det_map, h, (uint64_t)cid, (uint64_t)det_cnt, false)) {
              backing_release(w, det_res.backing);
              ok = false; break;
            }
            dets[det_cnt++] = (rst_det_t){
                .syn_id = h,
                .client_id = cid,
                .bk = det_res.backing,
                .desc = td,
                .can_linear_blit = det_res.can_linear_blit,
            };
            restored_objs++;
            continue;
          }

          if (restored_objs >= KMST_MAX_RESTORE_OBJS || !rst_u64_set_insert(&used_handles, h)) {
            snprintf(err_msg, sizeof(err_msg), "invalid or duplicate texture handle on restore");
            ok = false; break;
          }
          if (!rst_pair_map_inc_capped(&cid_counts, (uint64_t)cid, (uint64_t)want_type,
                                       w->max_textures_per_client)) {
            snprintf(err_msg, sizeof(err_msg), "restored textures exceed quota");
            ok = false; break;
          }

          bool is_alias = (tflags & KMST_TEX_FLAG_ALIAS) != 0u;
          bool is_view = !is_alias && ((td.flags & KMTL_TEX_DESC_FLAG_VIEW) != 0u);
          vk_tex_resolved_t res;
          memset(&res, 0, sizeof(res));

          if (is_alias) {
            vk_texture_t *canon = NULL;
            rst_det_t *dcanon = NULL;
            for (size_t ci = 0u; ci < w->textures_cap; ci++) {
              if (w->textures[ci].active && !w->textures[ci].pending_destroy &&
                  w->textures[ci].handle == td.parent_handle) {
                canon = &w->textures[ci];
                break;
              }
            }
            if (!canon) {
              for (size_t di = 0u; di < det_cnt; di++) {
                if (dets[di].syn_id == td.parent_handle && dets[di].bk) {
                  dcanon = &dets[di];
                  break;
                }
              }
            }
            if ((!canon || !canon->backing || canon->is_view) && !dcanon) {
              snprintf(err_msg, sizeof(err_msg),
                       "missing or invalid canonical texture for IOSurface alias restore");
              ok = false; break;
            }
            vk_image_backing_t *cbk = canon ? canon->backing : dcanon->bk;
            if (cbk->ref_count == UINT32_MAX) { ok = false; break; }
            res.backing = cbk;
            res.parent_user_swizzle = (VkComponentMapping){
                VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY,
                VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_IDENTITY,
            };
            res.is_iosurface = true;
            uint32_t base_pf = canon ? canon->mtl_pixel_format : dcanon->desc.pixel_format;
            uint32_t base_tt = canon ? canon->mtl_texture_type : dcanon->desc.texture_type;
            uint32_t base_w = canon ? canon->width : dcanon->desc.width;
            uint32_t base_h = canon ? canon->height : dcanon->desc.height;
            uint32_t alias_mtl_pf = td.pixel_format ? td.pixel_format : base_pf;
            uint32_t alias_mtl_tt = td.texture_type ? td.texture_type : base_tt;
            kido_vk_pixfmt_t alias_pf;
            uint32_t alias_sw_bc = 0u;
            uint32_t alias_sw_astc = 0u;
            VkImageType alias_img_type = VK_IMAGE_TYPE_2D;
            VkImageViewType alias_view_type = VK_IMAGE_VIEW_TYPE_2D;
            if (!worker_resolve_tex_pixfmt_ext(
                    w, alias_mtl_pf, alias_mtl_tt, base_w, base_h,
                    cbk->sw_bc_mtl_fmt != 0u, cbk->sw_astc_mtl_fmt != 0u,
                    cbk->sw_astc_mtl_fmt != 0u ? (cbk->sw_astc_is_bc7 ? 1 : 0) : -1,
                    &alias_pf, &alias_sw_bc, &alias_sw_astc, NULL) ||
                !kido_vk_map_texture_type(alias_mtl_tt, &alias_img_type, &alias_view_type) ||
                !kido_vk_iosurf_alias_compatible(&cbk->pixfmt, cbk->img_type,
                                                 cbk->is_cube_compatible, cbk->is_mutable_format,
                                                 cbk->array_layers, cbk->sample_count,
                                                 w->has_image_cube_array, cbk->sw_bc_mtl_fmt,
                                                 cbk->sw_astc_mtl_fmt, &alias_pf, alias_img_type,
                                                 alias_view_type, alias_sw_bc, alias_sw_astc)) {
              snprintf(err_msg, sizeof(err_msg),
                       "incompatible pixel format or texture type on IOSurface alias restore");
              ok = false; break;
            }
            res.pixfmt = alias_pf;
            res.sw_bc_mtl_fmt = alias_sw_bc;
            res.sw_astc_mtl_fmt = alias_sw_astc;
            res.view_type = alias_view_type;
            res.mtl_pixel_format = alias_mtl_pf;
            res.mtl_texture_type = alias_mtl_tt;
            if (canon) {
              res.width = canon->width;
              res.height = canon->height;
              res.depth = canon->depth;
              res.mip_levels = canon->mip_levels;
              res.array_length = canon->array_length;
              res.total_slices = canon->total_slices;
              res.sample_count = canon->sample_count;
              res.storage_mode = canon->storage_mode;
              res.usage = td.usage ? td.usage : canon->usage;
              res.can_linear_blit = canon->can_linear_blit;
            } else {
              res.width = dcanon->desc.width;
              res.height = dcanon->desc.height;
              res.depth = dcanon->desc.depth ? dcanon->desc.depth : 1u;
              res.mip_levels = dcanon->desc.mipmap_level_count ? dcanon->desc.mipmap_level_count : 1u;
              res.array_length = dcanon->desc.array_length ? dcanon->desc.array_length : 1u;
              res.total_slices = cbk->array_layers ? cbk->array_layers : 1u;
              res.sample_count = dcanon->desc.sample_count ? dcanon->desc.sample_count : 1u;
              res.storage_mode = dcanon->desc.storage_mode;
              res.usage = td.usage ? td.usage : dcanon->desc.usage;
              res.can_linear_blit = dcanon->can_linear_blit;
            }
            cbk->ref_count++;
            td.parent_handle = 0ULL;
            td.pixel_format = res.mtl_pixel_format;
            td.texture_type = res.mtl_texture_type;
            td.width = res.width;
            td.height = res.height;
            td.depth = res.depth;
            td.mipmap_level_count = res.mip_levels;
            td.array_length = res.array_length;
            td.sample_count = res.sample_count;
            td.storage_mode = res.storage_mode;
            td.usage = res.usage;
            res.desc = td;
            if (!rst_upload_tex_subimgs(w, &sr, NULL, NULL, false, false, NULL, 0ULL, &gpu_fatal)) {
              backing_release(w, res.backing);
              ok = false;
              break;
            }
          } else if (is_view) {
            vk_texture_t *par = find_texture(w, td.parent_handle, cid);
            rst_det_t *dpar = NULL;
            if (!par) {
              uint64_t di = 0ULL;
              if (rst_pair_map_find(&det_map, td.parent_handle, (uint64_t)cid, &di) &&
                  di < (uint64_t)det_cnt) {
                dpar = &dets[(size_t)di];
              }
            }
            if (!par && !dpar) { ok = false; break; }
            vk_tex_parent_info_t pinfo;
            if (par) {
              vk_tex_parent_info_from_tex(par, &pinfo);
            } else {
              memset(&pinfo, 0, sizeof(pinfo));
              pinfo.backing = dpar->bk;
              pinfo.pixfmt = dpar->bk->pixfmt;
              pinfo.mtl_texture_type = dpar->desc.texture_type;
              pinfo.mtl_pixel_format = dpar->desc.pixel_format;
              pinfo.sw_bc_mtl_fmt = dpar->bk->sw_bc_mtl_fmt;
              pinfo.sw_astc_mtl_fmt = dpar->bk->sw_astc_mtl_fmt;
              pinfo.width = dpar->bk->width;
              pinfo.height = dpar->bk->height;
              pinfo.depth = dpar->bk->depth;
              pinfo.mip_levels = dpar->bk->mip_levels;
              pinfo.total_slices = dpar->bk->array_layers;
              pinfo.sample_count = dpar->bk->sample_count;
              pinfo.storage_mode = dpar->desc.storage_mode;
              pinfo.usage = dpar->desc.usage
                                ? dpar->desc.usage
                                : ((dpar->desc.storage_mode == KMTL_STORAGE_MODE_MEMORYLESS) ? 0x4u : 0x1u);
              pinfo.user_swizzle = vk_tex_user_swizzle_from_desc(&dpar->desc);
              pinfo.can_linear_blit = dpar->can_linear_blit;
            }
            if (!vk_tex_resolve_view_desc(w, &pinfo, &td, true, &res, NULL, NULL)) {
              ok = false; break;
            }
            if (!rst_upload_tex_subimgs(w, &sr, NULL, NULL, false, false, NULL, 0ULL, &gpu_fatal)) {
              backing_release(w, res.backing);
              ok = false;
              break;
            }
          } else {
            if (!vk_tex_create_root_backing(w, &td, ckpt_sw_bc_decoded, false, &res,
                                            NULL, NULL, &gpu_fatal)) {
              ok = false; break;
            }
            if (!rst_upload_tex_subimgs(w, &sr, res.backing, &td, ckpt_sw_bc_decoded, true,
                                        &zero_bytes_restored, max_zero_bytes, &gpu_fatal)) {
              if ((!gpu_fatal && !w->aux_gpu_fault) || vkDeviceWaitIdle(w->device) == VK_SUCCESS) {
                backing_release(w, res.backing);
              }
              ok = false;
              break;
            }
          }

          if (!vk_tex_create_views_and_slot(w, cid, h, &res, NULL, NULL, NULL)) {
            backing_release(w, res.backing);
            ok = false;
            break;
          }
          if (h > max_handle) max_handle = h;
          restored_objs++;
        }
      } else if (want_type == KMST_SEC_SAMPLERS) {
        for (uint32_t k = 0; k < secs[si].count; k++) {
          uint64_t h = 0;
          uint32_t cid = 0;
          struct kmtl_sampler_desc sd;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_bytes(&r, &sd, sizeof(sd))) {
            ok = false; break;
          }
          if (!has_client(w, cid)) continue;
          if (restored_objs >= KMST_MAX_RESTORE_OBJS || !rst_u64_set_insert(&used_handles, h)) {
            snprintf(err_msg, sizeof(err_msg), "invalid or duplicate sampler handle on restore");
            ok = false; break;
          }
          if (!rst_pair_map_inc_capped(&cid_counts, (uint64_t)cid, (uint64_t)want_type,
                                       w->max_samplers_per_client)) {
            snprintf(err_msg, sizeof(err_msg), "restored samplers exceed quota");
            ok = false; break;
          }
          if (!vk_create_sampler_with_handle(w, cid, h, &sd, NULL, NULL, NULL)) { ok = false; break; }
          if (h > max_handle) max_handle = h;
          restored_objs++;
        }
      } else if (want_type == KMST_SEC_DEPTH_STENC) {
        for (uint32_t k = 0; k < secs[si].count; k++) {
          uint64_t h = 0;
          uint32_t cid = 0;
          struct kmtl_depth_stencil_desc dsd;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_bytes(&r, &dsd, sizeof(dsd))) {
            ok = false; break;
          }
          if (!has_client(w, cid)) continue;
          if (restored_objs >= KMST_MAX_RESTORE_OBJS || !rst_u64_set_insert(&used_handles, h)) {
            snprintf(err_msg, sizeof(err_msg), "invalid or duplicate depth-stencil handle on restore");
            ok = false; break;
          }
          if (!rst_pair_map_inc_capped(&cid_counts, (uint64_t)cid, (uint64_t)want_type,
                                       w->max_ds_per_client)) {
            snprintf(err_msg, sizeof(err_msg), "restored depth-stencil states exceed quota");
            ok = false; break;
          }
          if (!vk_create_depth_stencil_with_handle(w, cid, h, &dsd, NULL, NULL, NULL)) { ok = false; break; }
          if (h > max_handle) max_handle = h;
          restored_objs++;
        }
      } else if (want_type == KMST_SEC_RENDER_PSOS) {
        for (uint32_t k = 0; k < secs[si].count; k++) {
          uint64_t h = 0, plen = 0;
          uint32_t cid = 0;
          uint8_t vsha[KMST_SHA256_LEN], fsha[KMST_SHA256_LEN];
          uint8_t has_frag = 0;
          const uint8_t *pdata = NULL;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) ||
              !kmst_r_bytes(&r, vsha, KMST_SHA256_LEN) || !kmst_r_u8(&r, &has_frag) ||
              !kmst_r_bytes(&r, fsha, KMST_SHA256_LEN) || !kmst_r_u64(&r, &plen) ||
              plen > 65536u || !kmst_r_slice(&r, (size_t)plen, &pdata)) {
            ok = false; break;
          }
          if (!has_client(w, cid)) continue;
          if (restored_objs >= KMST_MAX_RESTORE_OBJS || !rst_u64_set_insert(&used_handles, h)) {
            snprintf(err_msg, sizeof(err_msg), "invalid or duplicate render PSO handle on restore");
            ok = false; break;
          }
          if (!rst_pair_map_inc_capped(&cid_counts, (uint64_t)cid, (uint64_t)want_type,
                                       w->max_rpsos_per_client)) {
            snprintf(err_msg, sizeof(err_msg), "restored render PSOs exceed quota");
            ok = false; break;
          }
          vk_fn_spec_t *vspec = NULL, *fspec = NULL;
          size_t vi = 0, fi = 0;
          if (rst_sha_map_find(&fn_map, vsha, &vi)) vspec = fn_specs[vi];
          if (has_frag && rst_sha_map_find(&fn_map, fsha, &fi)) fspec = fn_specs[fi];
          if (!rst_restore_render_pso(w, h, cid, vspec, has_frag ? fspec : NULL, pdata, (size_t)plen)) {
            ok = false; break;
          }
          if (h > max_handle) max_handle = h;
          restored_objs++;
        }
      } else if (want_type == KMST_SEC_SURFACES) {
        if (secs[si].count > 0u) {
          if (!w->surfaces_init) {
            if (!kmtl_surface_table_init(&w->surfaces, NULL)) {
              snprintf(err_msg, sizeof(err_msg), "surface table init failed on restore");
              ok = false;
              break;
            }
            kmtl_surface_table_set_quota(&w->surfaces, KMTL_MAX_SURFACES_PER_CLIENT);
            w->surfaces_init = true;
          }
          if (!w->display.enabled) {
            w->display.enabled = true;
            if (w->display.default_width == 0u) w->display.default_width = KMTL_DISP_DEF_W;
            if (w->display.default_height == 0u) w->display.default_height = KMTL_DISP_DEF_H;
          }
        }
        for (uint32_t k = 0u; k < secs[si].count && ok; k++) {
          kmtl_surface_t srec;
          memset(&srec, 0, sizeof(srec));
          uint32_t sflags = 0u;
          if (!rst_sr_u64(&sr, &srec.handle) || !rst_sr_u32(&sr, &srec.client_id) ||
              !rst_sr_u32(&sr, &srec.width) || !rst_sr_u32(&sr, &srec.height) ||
              !rst_sr_u32(&sr, &srec.pixel_format) || !rst_sr_u32(&sr, &srec.drawable_count) ||
              !rst_sr_u32(&sr, &sflags) || !rst_sr_u32(&sr, &srec.generation) ||
              !rst_sr_u64(&sr, &srec.next_drawable_id) || !rst_sr_u32(&sr, &srec.cursor)) {
            snprintf(err_msg, sizeof(err_msg), "truncated surface record on restore");
            ok = false;
            break;
          }
          if (srec.drawable_count < 2u || srec.drawable_count > KMTL_MAX_SWAPCHAIN_DRAWABLES ||
              srec.width < KMTL_DISPLAY_MIN_DIM || srec.width > KMTL_SURFACE_MAX_DIM ||
              srec.height < KMTL_DISPLAY_MIN_DIM || srec.height > KMTL_SURFACE_MAX_DIM ||
              !kmtl_surface_valid_pixel_format(srec.pixel_format)) {
            snprintf(err_msg, sizeof(err_msg), "invalid surface descriptor on restore");
            ok = false;
            break;
          }
          srec.framebuffer_only = (sflags & 1u) != 0u;
          srec.display_sync = (sflags & 2u) != 0u;
          bool belongs = has_client(w, srec.client_id);
          if (!belongs) {
            for (uint32_t d = 0u; d < srec.drawable_count; d++) {
              uint64_t th = 0ULL, did = 0ULL;
              uint32_t st = 0u, gen = 0u;
              if (!rst_sr_u64(&sr, &th) || !rst_sr_u64(&sr, &did) || !rst_sr_u32(&sr, &st) ||
                  !rst_sr_u32(&sr, &gen) ||
                  !rst_upload_tex_subimgs(w, &sr, NULL, NULL, false, false, NULL, 0ULL,
                                          &gpu_fatal)) {
                ok = false;
                break;
              }
            }
            continue;
          }
          if (restored_objs >= KMST_MAX_RESTORE_OBJS ||
              !rst_u64_set_insert(&used_handles, srec.handle)) {
            snprintf(err_msg, sizeof(err_msg), "invalid or duplicate surface handle on restore");
            ok = false;
            break;
          }
          if (!rst_pair_map_inc_capped(&cid_counts, (uint64_t)srec.client_id,
                                       (uint64_t)want_type, KMTL_MAX_SURFACES_PER_CLIENT)) {
            snprintf(err_msg, sizeof(err_msg), "restored surfaces exceed quota");
            ok = false;
            break;
          }
          for (uint32_t d = 0u; d < srec.drawable_count && ok; d++) {
            if (!rst_sr_u64(&sr, &srec.slots[d].tex_handle) ||
                !rst_sr_u64(&sr, &srec.slots[d].drawable_id) ||
                !rst_sr_u32(&sr, &srec.slots[d].state) ||
                !rst_sr_u32(&sr, &srec.slots[d].generation)) {
              snprintf(err_msg, sizeof(err_msg), "truncated surface swap slot on restore");
              ok = false;
              break;
            }
            if (srec.slots[d].tex_handle == 0ULL ||
                !rst_u64_set_insert(&used_handles, srec.slots[d].tex_handle)) {
              snprintf(err_msg, sizeof(err_msg), "duplicate swapchain texture handle on restore");
              ok = false;
              break;
            }
            vk_texture_t *stex = NULL;
            if (!alloc_swapchain_texture_with_handle(w, srec.client_id, srec.slots[d].tex_handle,
                                                     srec.width, srec.height, srec.pixel_format,
                                                     srec.framebuffer_only, NULL, &stex) ||
                !stex || !stex->backing) {
              snprintf(err_msg, sizeof(err_msg), "swapchain texture restore failed");
              ok = false;
              break;
            }
            if (!rst_upload_tex_subimgs(w, &sr, stex->backing, &stex->desc, false, true,
                                        &zero_bytes_restored, max_zero_bytes, &gpu_fatal)) {
              ok = false;
              break;
            }
            if (srec.slots[d].tex_handle > max_handle) max_handle = srec.slots[d].tex_handle;
          }
          if (!ok) break;
          if (!kmtl_surface_restore(&w->surfaces, &srec)) {
            snprintf(err_msg, sizeof(err_msg), "surface table restore failed");
            ok = false;
            break;
          }
          if (srec.handle > max_handle) max_handle = srec.handle;
          restored_objs++;
        }
      } else if (want_type == KMST_SEC_EVENTS) {
        for (uint32_t k = 0u; k < secs[si].count && ok; k++) {
          uint64_t h = 0ULL, sig_val = 0ULL;
          uint32_t cid = 0u;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_u64(&r, &sig_val)) {
            snprintf(err_msg, sizeof(err_msg), "truncated events section on restore");
            ok = false;
            break;
          }
          if (!has_client(w, cid)) continue;
          if (restored_objs >= KMST_MAX_RESTORE_OBJS || !rst_u64_set_insert(&used_handles, h)) {
            snprintf(err_msg, sizeof(err_msg), "invalid or duplicate event handle on restore");
            ok = false;
            break;
          }
          if (!rst_pair_map_inc_capped(&cid_counts, (uint64_t)cid, (uint64_t)want_type, 256u)) {
            snprintf(err_msg, sizeof(err_msg), "restored events exceed quota");
            ok = false;
            break;
          }
          size_t eidx = w->events_cap;
          for (size_t ej = 0u; ej < w->events_cap; ej++) {
            if (!w->events[ej].active) {
              eidx = ej;
              break;
            }
          }
          if (eidx == w->events_cap) {
            size_t ncap = 0u;
            vk_shared_event_t *ne = (vk_shared_event_t *)safe_grow_array(
                w->events, w->events_cap, 32u, sizeof(*ne), &ncap, true);
            if (!ne) {
              ok = false;
              break;
            }
            w->events = ne;
            w->events_cap = ncap;
          }
          w->events[eidx] = (vk_shared_event_t){
              .active = true,
              .handle = h,
              .client_id = cid,
              .signaled_value = sig_val,
          };
          if (h > max_handle) max_handle = h;
          restored_objs++;
        }
      } else if (want_type == KMST_SEC_DISPLAY) {
        if (secs[si].count >= 1u) {
          uint32_t has_disp = 0u, bw = 0u, bh = 0u, ww = 0u, wh = 0u, sm = 0u;
          uint64_t present_val = 0ULL;
          if (!kmst_r_u32(&r, &has_disp) || !kmst_r_u32(&r, &bw) || !kmst_r_u32(&r, &bh) ||
              !kmst_r_u32(&r, &ww) || !kmst_r_u32(&r, &wh) || !kmst_r_u32(&r, &sm) ||
              !kmst_r_u64(&r, &present_val)) {
            snprintf(err_msg, sizeof(err_msg), "truncated display section on restore");
            ok = false;
            break;
          }
          /* Black-Hole / Headless / WebDisplay / KMS rebind: preserve active host display sink
           * (KMS or WebDisplay mailbox) if already attached; otherwise enable headless Black-Hole
           * display with restored geometry so guest presents never stall or fail. */
          if (has_disp && !w->display.enabled) {
            uint32_t dw = (ww >= KMTL_DISPLAY_MIN_DIM && ww <= KMTL_SURFACE_MAX_DIM) ? ww : KMTL_DISP_DEF_W;
            uint32_t dh = (wh >= KMTL_DISPLAY_MIN_DIM && wh <= KMTL_SURFACE_MAX_DIM) ? wh : KMTL_DISP_DEF_H;
            w->display.enabled = true;
            w->display.default_width = dw;
            w->display.default_height = dh;
          }
          if (present_val > w->display.published_seq) {
            w->display.published_seq = present_val;
          }
        }
      } else if (want_type == KMST_SEC_IOSURFACES) {
        if (secs[si].count > 0u && !w->iosurfaces.initialized) {
          if (!kido_vk_iosurf_table_init(&w->iosurfaces, KMTL_MAX_IOSURF_GLOBAL,
                                         KMTL_MAX_IOSURF_CLIENT)) {
            snprintf(err_msg, sizeof(err_msg), "IOSurface registry init failed on restore");
            ok = false;
            break;
          }
        }
        for (uint32_t k = 0u; k < secs[si].count && ok; k++) {
          uint8_t tok[KMTL_IOSURFACE_TOKEN_LEN];
          uint64_t canon_h = 0ULL;
          uint32_t bpr = 0u, iflags = 0u, hcnt = 0u;
          if (!kmst_r_bytes(&r, tok, sizeof(tok)) || !kmst_r_u64(&r, &canon_h) ||
              !kmst_r_u32(&r, &bpr) || !kmst_r_u32(&r, &iflags) || !kmst_r_u32(&r, &hcnt) ||
              hcnt == 0u || (uint64_t)hcnt > (uint64_t)(r.len - r.pos) / 12ULL) {
            snprintf(err_msg, sizeof(err_msg), "truncated or invalid iosurfaces section on restore");
            ok = false;
            break;
          }
          if (restored_objs >= KMST_MAX_RESTORE_OBJS) {
            snprintf(err_msg, sizeof(err_msg), "restored iosurfaces exceed object limit");
            ok = false;
            break;
          }
          kido_vk_iosurf_holder_t *holders =
              (kido_vk_iosurf_holder_t *)calloc(hcnt, sizeof(*holders));
          if (!holders) {
            ok = false;
            break;
          }
          size_t live_hcnt = 0u;
          vk_texture_t *canon = NULL;
          for (size_t ci = 0u; ci < w->textures_cap; ci++) {
            if (w->textures[ci].active && !w->textures[ci].pending_destroy &&
                !w->textures[ci].is_view && w->textures[ci].handle == canon_h) {
              canon = &w->textures[ci];
              break;
            }
          }
          if (canon && !canon->backing) canon = NULL;
          for (uint32_t hi = 0u; hi < hcnt; hi++) {
            uint64_t hh = 0ULL;
            uint32_t hcid = 0u;
            if (!kmst_r_u64(&r, &hh) || !kmst_r_u32(&r, &hcid)) {
              snprintf(err_msg, sizeof(err_msg), "truncated iosurface holder entry on restore");
              ok = false;
              break;
            }
            vk_texture_t *ht = find_texture(w, hh, hcid);
            if (ht) {
              if (!ht->backing) {
                snprintf(err_msg, sizeof(err_msg), "iosurface holder missing backing on restore");
                ok = false;
                break;
              }
              if (!canon) {
                if (ht->is_view) {
                  snprintf(err_msg, sizeof(err_msg), "iosurface holder is a texture view on restore");
                  ok = false;
                  break;
                }
                canon = ht;
              } else if (ht->backing != canon->backing) {
                snprintf(err_msg, sizeof(err_msg), "iosurface holder backing mismatch on restore");
                ok = false;
                break;
              }
              ht->is_iosurface = true;
              holders[live_hcnt].handle = hh;
              holders[live_hcnt].client_id = hcid;
              live_hcnt++;
            }
          }
          if (!ok) {
            free(holders);
            break;
          }
          if (live_hcnt == 0u) {
            free(holders);
            continue;
          }
          if (!canon || !canon->backing) {
            free(holders);
            snprintf(err_msg, sizeof(err_msg), "missing canonical texture for iosurface restore");
            ok = false;
            break;
          }
          const vk_rst_igrant_t *ig = NULL;
          for (size_t gi = 0u; gi < igrant_cnt; gi++) {
            if (memcmp(igrants[gi].token, tok, sizeof(tok)) == 0) { ig = &igrants[gi]; break; }
          }
          kido_vk_iosurf_meta_t meta;
          memset(&meta, 0, sizeof(meta));
          meta.width = ig ? ig->width : canon->width;
          meta.height = ig ? ig->height : canon->height;
          meta.depth = ig ? ig->depth : canon->depth;
          meta.mip_levels = ig ? ig->mip_levels : canon->mip_levels;
          meta.sample_count = canon->sample_count;
          meta.array_length = ig ? ig->array_length : canon->array_length;
          meta.pixel_format = ig ? ig->pixel_format : canon->mtl_pixel_format;
          meta.bytes_per_row = bpr ? bpr
                                   : kido_vk_iosurf_compute_bpr(meta.width, canon->pixfmt.block_w,
                                                                canon->pixfmt.block_bytes, 0u);
          meta.texture_type = ig ? ig->texture_type : canon->mtl_texture_type;
          meta.storage_mode = canon->storage_mode;
          meta.usage = ig ? ig->usage : canon->usage;
          meta.flags = iflags;
          meta.base_level = ig ? ig->base_level : 0u;
          meta.level_count = ig ? ig->level_count : meta.mip_levels;
          meta.base_slice = ig ? ig->base_slice : 0u;
          meta.slice_count = ig ? ig->slice_count : canon->total_slices;
          meta.sw_bc_mtl_fmt = canon->sw_bc_mtl_fmt;
          uint32_t sw_flags = 0u;
          vk_tex_encode_user_swizzle(canon->user_swizzle, &sw_flags, meta.swizzle);
          meta.has_swizzle = (sw_flags & KMTL_TEX_DESC_FLAG_SWIZZLE) != 0u;
          meta.can_linear_blit = canon->can_linear_blit;

          bool took_ref = false;
          int32_t rst_rc = kido_vk_iosurf_restore_entry(&w->iosurfaces, tok, canon->backing, &meta,
                                                        holders, live_hcnt, &took_ref);
          free(holders);
          if (rst_rc != KMTL_OK) {
            snprintf(err_msg, sizeof(err_msg), "iosurface registry restore failed");
            ok = false;
            break;
          }
          if (took_ref) {
            if (canon->backing->ref_count == UINT32_MAX) {
              ok = false;
              break;
            }
            canon->backing->ref_count++;
          }
          restored_objs++;
        }
      }
      if (ok && (use_sr ? (sr.pos != sr.len) : (r.pos != r.len))) ok = false;
    }
  }

  if ((!gpu_fatal && !w->aux_gpu_fault) || vkDeviceWaitIdle(w->device) == VK_SUCCESS) {
    for (size_t i = 0; i < det_cnt; i++) backing_release(w, dets[i].bk);
  }
  free(dets);
  free(igrants);
  for (size_t i = 0; i < fn_spec_cnt; i++) fn_spec_release(w, fn_specs[i]);
  free(fn_specs);
  for (size_t i = 0; i < lib_blob_cnt; i++) lib_blob_release(w, lib_blobs[i]);
  free(lib_blobs);
  air_sandbox_kill_client(w, 0u);
  free(spv_cache);
  rst_sha_map_free(&spv_map);
  rst_sha_map_free(&seen_spv_map);
  rst_sha_map_free(&lib_map);
  rst_sha_map_free(&fn_map);
  rst_pair_map_free(&bmeta_map);
  rst_pair_map_free(&det_map);
  rst_pair_map_free(&cid_counts);
  rst_pair_map_free(&qslot_map);
  rst_u64_set_free(&used_handles);

  if (!ok) {
    if (gpu_fatal || w->aux_gpu_fault) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "GPU transfer failed during restore", out_cap);
      return false;
    }
    (void)reset_all(w);
    return send_err(w->sock_fd, KMTL_ERR_IO, err_msg, out_cap);
  }
  if (w->next_handle <= max_handle) w->next_handle = max_handle + 1ULL;
  if (w->next_handle == 0ULL) w->next_handle = 1ULL;
  if (w->next_handle > UINT64_MAX - 2ULL) {
    w->next_handle = 1ULL;
    w->handles_wrapped = true;
  } else {
    w->handles_wrapped = false;
  }
  w->next_buf_handle = (max_buf_handle < (uint64_t)(KMTL_PTR_TAG_BYTES - 1u))
                           ? (max_buf_handle + 1ULL)
                           : 1ULL;

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.arg0 = restored_objs;
  resp.arg1 = spv_hits;
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

static bool handle_vmm_restore_buf(worker_t *w,
                                   const struct kmtl_req_hdr *req,
                                   const uint8_t *in_payload,
                                   size_t in_len,
                                   uint32_t out_cap) {
  if (!in_payload || in_len < sizeof(kmst_header_t)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "truncated KMST checkpoint payload", out_cap);
  }
  kmst_header_t hdr;
  memcpy(&hdr, in_payload, sizeof(hdr));
  if (hdr.magic != KMST_MAGIC || hdr.version != KMST_VERSION ||
      hdr.section_count > KMST_MAX_SECTIONS || hdr.next_handle == UINT64_MAX) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid KMST checkpoint header", out_cap);
  }

  rst_sec_t secs[KMST_MAX_SECTIONS];
  memset(secs, 0, sizeof(secs));
  uint32_t nsecs = 0u;
  kmst_rd_t top;
  kmst_rd_init(&top, in_payload, in_len);
  top.pos = sizeof(hdr);
  for (uint32_t i = 0u; i < hdr.section_count; i++) {
    kmst_sec_hdr_t sh;
    if (!kmst_r_bytes(&top, &sh, sizeof(sh))) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "truncated KMST section header", out_cap);
    }
    const uint8_t *sdata = NULL;
    if (sh.payload_bytes > (uint64_t)(in_len - top.pos) ||
        !kmst_r_slice(&top, (size_t)sh.payload_bytes, &sdata)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "truncated KMST section payload", out_cap);
    }
    secs[nsecs].type = sh.type;
    secs[nsecs].count = sh.count;
    secs[nsecs].data = sdata;
    secs[nsecs].owned_buf = NULL;
    secs[nsecs].fd = -1;
    secs[nsecs].file_off = 0ULL;
    secs[nsecs].len = sh.payload_bytes;
    nsecs++;
  }
  if (top.pos != in_len) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "trailing bytes after KMST sections", out_cap);
  }
  return handle_vmm_restore_sections(w, req, &hdr, secs, nsecs, out_cap);
}

bool handle_vmm_restore(worker_t *w,
                               const struct kmtl_req_hdr *req,
                               const uint8_t *in_payload,
                               uint32_t in_len,
                               uint32_t out_cap) {
  return handle_vmm_restore_buf(w, req, in_payload, (size_t)in_len, out_cap);
}

bool handle_vmm_restore_fd(worker_t *w,
                                  const struct kmtl_req_hdr *req,
                                  uint32_t out_cap,
                                  int *passed_fd) {
  int fd = (passed_fd) ? *passed_fd : -1;
  if (fd < 0) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "missing restore fd", out_cap);
  }
  *passed_fd = -1;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(kmst_header_t)) {
    close(fd);
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid or truncated restore fd", out_cap);
  }
  uint64_t fsize = (uint64_t)st.st_size;
  if (req->arg1 != 0 && fsize != req->arg1) {
    close(fd);
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "restore fd size mismatch", out_cap);
  }
  uint64_t vram_cap = (w->max_vram_bytes > 0ULL) ? w->max_vram_bytes : KMTL_CAP_MAX_VRAM_BYTES;
  uint64_t max_restore = (vram_cap <= UINT64_MAX - KMST_MAX_RESTORE_BYTES)
                             ? (vram_cap + KMST_MAX_RESTORE_BYTES)
                             : UINT64_MAX;
  if (fsize > max_restore || fsize > (uint64_t)INT64_MAX) {
    close(fd);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "restore fd exceeds checkpoint size limit", out_cap);
  }

  kmst_header_t hdr;
  if (!pread_full(fd, &hdr, sizeof(hdr), 0ULL)) {
    close(fd);
    return send_err(w->sock_fd, KMTL_ERR_IO, "failed reading KMST header from restore fd", out_cap);
  }
  if (hdr.magic != KMST_MAGIC || hdr.version != KMST_VERSION ||
      hdr.section_count > KMST_MAX_SECTIONS || hdr.next_handle == UINT64_MAX) {
    close(fd);
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid KMST checkpoint header", out_cap);
  }

  /* Index TLV sections directly from fd; buffer metadata sections bounded by
   * KMST_MAX_RESTORE_BYTES while streaming bulk buffer/texture/surface payloads in slabs. */
  rst_sec_t secs[KMST_MAX_SECTIONS];
  memset(secs, 0, sizeof(secs));
  uint32_t nsecs = 0u;
  uint64_t pos = (uint64_t)sizeof(hdr);
  uint64_t meta_bytes = 0ULL;
  int32_t err_code = KMTL_OK;
  const char *err_str = NULL;

  for (uint32_t i = 0u; i < hdr.section_count; i++) {
    if (fsize - pos < (uint64_t)sizeof(kmst_sec_hdr_t)) {
      err_code = KMTL_ERR_INVAL;
      err_str = "truncated KMST section header";
      break;
    }
    kmst_sec_hdr_t sh;
    if (!pread_full(fd, &sh, sizeof(sh), pos)) {
      err_code = KMTL_ERR_IO;
      err_str = "failed reading KMST section header from restore fd";
      break;
    }
    pos += (uint64_t)sizeof(sh);
    if (sh.payload_bytes > fsize - pos) {
      err_code = KMTL_ERR_INVAL;
      err_str = "truncated KMST section payload";
      break;
    }
    secs[nsecs].type = sh.type;
    secs[nsecs].count = sh.count;
    secs[nsecs].file_off = pos;
    secs[nsecs].len = sh.payload_bytes;
    if (rst_sec_is_streamed(sh.type)) {
      secs[nsecs].data = NULL;
      secs[nsecs].owned_buf = NULL;
      secs[nsecs].fd = fd;
    } else {
      if (sh.payload_bytes > KMST_MAX_RESTORE_BYTES - meta_bytes ||
          sh.payload_bytes > (uint64_t)SIZE_MAX) {
        err_code = KMTL_ERR_NOMEM;
        err_str = "restore fd metadata exceeds checkpoint size limit";
        break;
      }
      meta_bytes += sh.payload_bytes;
      uint8_t *sbuf = (uint8_t *)malloc(sh.payload_bytes ? (size_t)sh.payload_bytes : 1u);
      if (!sbuf) {
        err_code = KMTL_ERR_NOMEM;
        err_str = "host OOM reading restore fd section";
        break;
      }
      if (sh.payload_bytes > 0ULL && !pread_full(fd, sbuf, (size_t)sh.payload_bytes, pos)) {
        free(sbuf);
        err_code = KMTL_ERR_IO;
        err_str = "failed reading KMST section from restore fd";
        break;
      }
      secs[nsecs].data = sbuf;
      secs[nsecs].owned_buf = sbuf;
      secs[nsecs].fd = -1;
    }
    pos += sh.payload_bytes;
    nsecs++;
  }

  if (err_code == KMTL_OK && pos != fsize) {
    err_code = KMTL_ERR_INVAL;
    err_str = "trailing bytes after KMST sections";
  }
  if (err_code == KMTL_OK) {
    uint8_t extra = 0u;
    ssize_t tail;
    do {
      tail = pread(fd, &extra, 1u, (off_t)fsize);
    } while (tail < 0 && errno == EINTR);
    if (tail != 0) {
      err_code = KMTL_ERR_IO;
      err_str = "restore fd grew concurrently during read";
    }
  }

  bool ok = false;
  if (err_code != KMTL_OK) {
    ok = send_err(w->sock_fd, err_code, err_str, out_cap);
  } else {
    ok = handle_vmm_restore_sections(w, req, &hdr, secs, nsecs, out_cap);
  }

  for (uint32_t i = 0u; i < nsecs; i++) {
    free(secs[i].owned_buf);
  }
  close(fd);
  return ok;
}

