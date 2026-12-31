/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Transactional KMST v1 checkpoint restore preflight validator.
 * Verifies framing, quotas, SHM ranges, handle uniqueness, SHA-256 digests,
 * and IOSurface grant authorization for cross-client aliases before live
 * worker state is reset.
 */
#include "kmtl_core_worker_kmst_internal.h"

#include <stdlib.h>

typedef struct {
  uint64_t *keys;
  size_t cap;
  size_t count;
} pf_u64_set_t;

typedef struct {
  uint32_t client_id;
  uint64_t comp_len;
  uint32_t comp_slot_count;
  uint64_t comp_used_mask;
  uint32_t n_libs;
  uint32_t n_fns;
  uint32_t n_psos;
  uint32_t n_queues;
  uint32_t n_bufs;
  uint32_t n_texs;
  uint32_t n_samps;
  uint32_t n_ds;
  uint32_t n_rpsos;
  uint32_t n_surfs;
  uint32_t n_events;
} pf_client_t;

typedef struct {
  uint64_t handle;
  uint32_t client_id;
  uint64_t root_handle;
  uint32_t root_client_id;
  uint32_t root_usage;
  bool is_detached;
  bool is_alias;
  bool is_view;
  struct kmtl_texture_desc desc;
} pf_tex_t;

typedef struct {
  uint64_t alias_handle;
  uint32_t alias_cid;
  uint64_t canon_handle;
  uint32_t grant_usage;
  uint32_t pixel_format;
  uint32_t texture_type;
  uint32_t base_level;
  uint32_t level_count;
  uint32_t base_slice;
  uint32_t slice_count;
} pf_iosurf_grant_t;

typedef struct {
  uint8_t token[KMTL_IOSURFACE_TOKEN_LEN];
  uint64_t canon_handle;
  kido_vk_iosurf_meta_t meta;
} pf_iosurf_seen_t;

static uint64_t mix_u64(uint64_t x) {
  x ^= x >> 33;
  x *= 0xff51afd7ed558ccdULL;
  x ^= x >> 33;
  x *= 0xc4ceb9fe1a85ec53ULL;
  x ^= x >> 33;
  return x;
}

static void pf_u64_set_free(pf_u64_set_t *s) {
  free(s->keys);
  memset(s, 0, sizeof(*s));
}

static bool pf_u64_set_insert(pf_u64_set_t *s, uint64_t k) {
  if (k == 0ULL) return false;
  if (s->count * 2u >= s->cap) {
    size_t ncap = s->cap ? s->cap * 2u : 128u;
    if (ncap < s->cap || ncap > SIZE_MAX / sizeof(uint64_t)) return false;
    uint64_t *nk = (uint64_t *)calloc(ncap, sizeof(uint64_t));
    if (!nk) return false;
    for (size_t i = 0u; i < s->cap; i++) {
      if (s->keys[i] == 0ULL) continue;
      size_t idx = (size_t)(mix_u64(s->keys[i]) & (uint64_t)(ncap - 1u));
      while (nk[idx] != 0ULL) idx = (idx + 1u) & (ncap - 1u);
      nk[idx] = s->keys[i];
    }
    free(s->keys);
    s->keys = nk;
    s->cap = ncap;
  }
  size_t idx = (size_t)(mix_u64(k) & (uint64_t)(s->cap - 1u));
  while (s->keys[idx] != 0ULL) {
    if (s->keys[idx] == k) return false;
    idx = (idx + 1u) & (s->cap - 1u);
  }
  s->keys[idx] = k;
  s->count++;
  return true;
}

static pf_client_t *find_pf_client(pf_client_t *arr, size_t n, uint32_t cid) {
  for (size_t i = 0u; i < n; i++) {
    if (arr[i].client_id == cid) return &arr[i];
  }
  return NULL;
}

static pf_tex_t *find_pf_tex(pf_tex_t *arr, size_t n, uint64_t h, uint32_t cid, bool want_det) {
  for (size_t i = 0u; i < n; i++) {
    if (arr[i].is_detached != want_det) continue;
    if (arr[i].handle == h && (cid == 0u || arr[i].client_id == cid)) return &arr[i];
  }
  return NULL;
}

static bool kmst_sec_is_known_core(uint32_t sec_type) {
  if (kmst_sec_is_skippable_cache(sec_type)) return true;
  if (sec_type >= KMST_SEC_SLOTS && sec_type <= KMST_SEC_IOSURFACES) return true;
  return sec_type == KMST_SEC_BUF_SHM_META ||
         sec_type == KMST_SEC_SLOT_NEXT_HANDLE ||
         sec_type == KMST_SEC_GPU_VA_META ||
         sec_type == KMST_SEC_IOSURF_GRANTS;
}

static bool pf_skip_tex_subimgs(kmst_rd_t *r,
                                const struct kmtl_texture_desc *td,
                                bool validate_aspects,
                                char *err_buf,
                                size_t err_cap) {
  uint32_t nsubs = 0u;
  if (!kmst_r_u32(r, &nsubs) || nsubs > 65536u) {
    kmst_rst_set_err(err_buf, err_cap, "invalid texture subimage count on restore");
    return false;
  }
  kmtl_tex_aspect_info_t tai;
  bool have_tai = validate_aspects && td && kmtl_pixfmt_aspect_info(td->pixel_format, &tai);
  if (validate_aspects && nsubs > 0u && !have_tai) {
    kmst_rst_set_err(err_buf, err_cap, "unsupported texture pixel format on restore");
    return false;
  }
  for (uint32_t sub = 0u; sub < nsubs; sub++) {
    uint32_t sl = 0u, mip = 0u, asp = 0u, sw = 0u, shh = 0u, sd = 0u;
    uint64_t bpr = 0ULL, bpi = 0ULL, dlen = 0ULL;
    uint8_t dkind = 0u;
    if (!kmst_r_u32(r, &sl) || !kmst_r_u32(r, &mip) || !kmst_r_u32(r, &asp) ||
        !kmst_r_u32(r, &sw) || !kmst_r_u32(r, &shh) || !kmst_r_u32(r, &sd) ||
        !kmst_r_u64(r, &bpr) || !kmst_r_u64(r, &bpi) ||
        !kmst_r_u8(r, &dkind) || !kmst_r_u64(r, &dlen)) {
      kmst_rst_set_err(err_buf, err_cap, "truncated texture subimage header on restore");
      return false;
    }
    if (dkind == KMST_DATA_RAW) {
      const uint8_t *px = NULL;
      if (dlen > (uint64_t)(r->len - r->pos) || !kmst_r_slice(r, (size_t)dlen, &px)) {
        kmst_rst_set_err(err_buf, err_cap, "truncated texture pixel payload on restore");
        return false;
      }
      if (validate_aspects && td) {
        uint32_t abpp = 0u;
        bool asp_ok = false;
        for (uint32_t ai = 0u; ai < tai.aspect_count; ai++) {
          if (tai.aspect_codes[ai] == asp) {
            asp_ok = true;
            abpp = tai.aspect_bpp[ai];
            break;
          }
        }
        if (!asp_ok || !kmtl_texture_validate_xfer_layout(td, abpp, sl, mip, 0u, 0u, 0u, sw, shh,
                                                          sd, bpr, bpi, dlen, NULL, NULL, NULL)) {
          kmst_rst_set_err(err_buf, err_cap, "invalid texture subresource layout or aspect on restore");
          return false;
        }
      }
    } else if (dkind != KMST_DATA_NONE && dkind != KMST_DATA_ZERO) {
      kmst_rst_set_err(err_buf, err_cap, "invalid texture data encoding on restore");
      return false;
    }
  }
  return true;
}

static bool pf_count_lib_blob(const kmtl_core_worker_t *w,
                              rst_lib_blob_t *lblobs,
                              size_t lblob_cnt,
                              const uint8_t sha[KMST_SHA256_LEN],
                              uint64_t *src_bytes_io,
                              uint64_t *bin_bytes_io,
                              char *err_buf,
                              size_t err_cap) {
  if (kmst_rst_sha_is_zero(sha)) return true;
  rst_lib_blob_t *lb = kmst_rst_find_lib(lblobs, lblob_cnt, sha);
  if (!lb) {
    kmst_rst_set_err(err_buf, err_cap, "unresolved library blob digest on restore");
    return false;
  }
  if (lb->preflight_counted) return true;
  uint64_t per_src = w->quotas.max_lib_source_bytes ? w->quotas.max_lib_source_bytes
                                                    : KMTL_CORE_MAX_LIB_SOURCE_BYTES;
  uint64_t tot_src = w->quotas.max_total_lib_source_bytes ? w->quotas.max_total_lib_source_bytes
                                                          : KMTL_CORE_MAX_TOTAL_LIB_SOURCE_BYTES;
  uint64_t tot_bin = w->quotas.max_total_lib_binary_bytes ? w->quotas.max_total_lib_binary_bytes
                                                          : KMTL_CORE_MAX_TOTAL_LIB_BINARY_BYTES;
  if (lb->kind == KMST_LIB_SOURCE) {
    if ((uint64_t)lb->len > per_src || (uint64_t)lb->len > tot_src - *src_bytes_io) {
      kmst_rst_set_err(err_buf, err_cap, "restored source libraries exceed byte quota");
      return false;
    }
    *src_bytes_io += (uint64_t)lb->len;
  } else {
    if ((uint64_t)lb->len > tot_bin - *bin_bytes_io) {
      kmst_rst_set_err(err_buf, err_cap, "restored binary libraries exceed byte quota");
      return false;
    }
    *bin_bytes_io += (uint64_t)lb->len;
  }
  lb->preflight_counted = true;
  return true;
}

/* Parse & validate all metadata, quotas, SHM ranges, handles, digests, and IOSurface grants
 * before touching live worker state. */
bool kmtl_core_kmst_preflight_all(const kmtl_core_worker_t *w,
                               uint32_t target_slot,
                               bool filter_slot,
                               const kmst_sec_view_t *secs,
                               uint32_t nsecs,
                               kmst_buf_shm_meta_t **out_bmetas,
                               size_t *out_bmeta_cnt,
                               kmst_buf_va_meta_t **out_vmetas,
                               size_t *out_vmeta_cnt,
                               uint64_t *out_va_next,
                               uint64_t *out_slot_next_handle,
                               rst_lib_blob_t **out_lblobs,
                               size_t *out_lblob_cnt,
                               rst_fn_spec_t **out_fspecs,
                               size_t *out_fspec_cnt,
                               rst_iosurf_grant_t **out_igrants,
                               size_t *out_igrant_cnt,
                               char *err_buf,
                               size_t err_cap) {
  kmtl_shm_alloc_t tmp_shm;
  if (!kmtl_shm_init(&tmp_shm, w->shm_size)) {
    kmst_rst_set_err(err_buf, err_cap, "preflight SHM init failed");
    return false;
  }

  pf_u64_set_t handles = {0};
  pf_client_t *clients = NULL;
  size_t client_cnt = 0u, client_cap = 0u;
  pf_tex_t *texs = NULL;
  size_t tex_cnt = 0u, tex_cap = 0u;
  pf_iosurf_grant_t *grants = NULL;
  size_t grant_cnt = 0u, grant_cap = 0u;
  pf_iosurf_seen_t *seen_isurfs = NULL;
  size_t seen_isurf_cnt = 0u, seen_isurf_cap = 0u;

  kmst_buf_shm_meta_t *bmetas = NULL;
  size_t bmeta_cnt = 0u;
  kmst_buf_va_meta_t *vmetas = NULL;
  size_t vmeta_cnt = 0u;
  uint64_t va_next = KMTL_CORE_GUEST_VA_BASE;
  uint64_t slot_next_h = 0ULL;
  rst_lib_blob_t *lblobs = NULL;
  size_t lblob_cnt = 0u;
  rst_fn_spec_t *fspecs = NULL;
  size_t fspec_cnt = 0u;
  rst_iosurf_grant_t *igrants = NULL;
  size_t igrant_cnt = 0u;

  uint64_t pf_vram = 0ULL;
  uint64_t pf_fn_bytes = 0ULL;
  uint64_t pf_lib_src_bytes = 0ULL;
  uint64_t pf_lib_bin_bytes = 0ULL;
  uint64_t fn_cap =
      w->quotas.max_total_fn_bytes ? w->quotas.max_total_fn_bytes : KMTL_CORE_MAX_TOTAL_FN_BYTES;
  bool ok = true;

  for (uint32_t si = 0u; si < nsecs && ok; si++) {
    if (!kmst_sec_is_known_core(secs[si].type)) {
      kmst_rst_set_err(err_buf, err_cap, "unknown KMST section type on restore");
      ok = false;
      break;
    }
    if (kmst_sec_is_skippable_cache(secs[si].type) || secs[si].type == KMST_SEC_SLOTS) continue;
    if (secs[si].count > KMST_CORE_MAX_TABLE_ENTRIES) {
      kmst_rst_set_err(err_buf, err_cap, "KMST section entry count exceeds limit");
      ok = false;
      break;
    }

    kmst_rd_t r;
    kmst_rd_init(&r, secs[si].data, secs[si].len);
    if (secs[si].type == KMST_SEC_SLOT_NEXT_HANDLE) {
      for (uint32_t k = 0u; k < secs[si].count; k++) {
        kmst_slot_next_handle_t nh;
        if (!kmst_r_slot_next_handle(&r, &nh) || nh.next_handle == UINT64_MAX) {
          kmst_rst_set_err(err_buf, err_cap, "invalid slot next_handle record");
          ok = false; break;
        }
        if ((!filter_slot || nh.slot_id == target_slot) && nh.next_handle > slot_next_h) {
          slot_next_h = nh.next_handle;
        }
      }
      if (ok && r.pos != r.len) ok = false;
    } else if (secs[si].type == KMST_SEC_BUF_SHM_META) {
      if (bmeta_cnt > KMST_CORE_MAX_TABLE_ENTRIES - secs[si].count) { ok = false; break; }
      if (secs[si].count > 0u) {
        kmst_buf_shm_meta_t *nb = (kmst_buf_shm_meta_t *)realloc(
            bmetas, (bmeta_cnt + secs[si].count) * sizeof(*nb));
        if (!nb) { ok = false; break; }
        bmetas = nb;
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          if (!kmst_r_buf_shm_meta(&r, &bmetas[bmeta_cnt])) { ok = false; break; }
          bmeta_cnt++;
        }
      }
      if (ok && r.pos != r.len) ok = false;
    } else if (secs[si].type == KMST_SEC_GPU_VA_META) {
      uint64_t vn = 0ULL;
      if (!kmst_r_u64(&r, &vn) || vn < KMTL_CORE_GUEST_VA_BASE || vn >= KMTL_CORE_GUEST_VA_LIMIT) {
        kmst_rst_set_err(err_buf, err_cap, "invalid GPU VA metadata header");
        ok = false; break;
      }
      if (vn > va_next) va_next = vn;
      if (vmeta_cnt > KMST_CORE_MAX_TABLE_ENTRIES - secs[si].count) { ok = false; break; }
      if (secs[si].count > 0u) {
        kmst_buf_va_meta_t *nv = (kmst_buf_va_meta_t *)realloc(
            vmetas, (vmeta_cnt + secs[si].count) * sizeof(*nv));
        if (!nv) { ok = false; break; }
        vmetas = nv;
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          kmst_buf_va_meta_t vm;
          if (!kmst_r_u64(&r, &vm.handle) || !kmst_r_u32(&r, &vm.client_id) ||
              !kmst_r_u64(&r, &vm.guest_va) ||
              (vm.guest_va != 0ULL &&
               (vm.guest_va < KMTL_CORE_GUEST_VA_BASE ||
                vm.guest_va >= KMTL_CORE_GUEST_VA_LIMIT ||
                (vm.guest_va & (KMTL_CORE_GUEST_VA_GUARD - 1ULL)) != 0ULL))) {
            kmst_rst_set_err(err_buf, err_cap, "invalid GPU VA metadata record");
            ok = false; break;
          }
          vmetas[vmeta_cnt++] = vm;
        }
      }
      if (ok && r.pos != r.len) ok = false;
    } else if (secs[si].type == KMST_SEC_IOSURF_GRANTS) {
      if (igrant_cnt > KMST_CORE_MAX_TABLE_ENTRIES - secs[si].count) { ok = false; break; }
      if (secs[si].count > 0u) {
        rst_iosurf_grant_t *ng = (rst_iosurf_grant_t *)realloc(
            igrants, (igrant_cnt + secs[si].count) * sizeof(*ng));
        if (!ng) { ok = false; break; }
        igrants = ng;
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          rst_iosurf_grant_t g;
          if (!kmst_r_bytes(&r, g.token, sizeof(g.token)) ||
              !kmst_r_u32(&r, &g.usage) || !kmst_r_u32(&r, &g.pixel_format) ||
              !kmst_r_u32(&r, &g.texture_type) || !kmst_r_u32(&r, &g.width) ||
              !kmst_r_u32(&r, &g.height) || !kmst_r_u32(&r, &g.depth) ||
              !kmst_r_u32(&r, &g.mip_levels) || !kmst_r_u32(&r, &g.array_length) ||
              !kmst_r_u32(&r, &g.base_level) || !kmst_r_u32(&r, &g.level_count) ||
              !kmst_r_u32(&r, &g.base_slice) || !kmst_r_u32(&r, &g.slice_count)) {
            kmst_rst_set_err(err_buf, err_cap, "truncated iosurface grant metadata on restore");
            ok = false; break;
          }
          igrants[igrant_cnt++] = g;
        }
      }
      if (ok && r.pos != r.len) ok = false;
    }
  }

  /* Preflight Pass 1: Clients, Lib blobs, Fn specs. */
  for (uint32_t si = 0u; si < nsecs && ok; si++) {
    kmst_rd_t r;
    kmst_rd_init(&r, secs[si].data, secs[si].len);
    if (secs[si].type == KMST_SEC_CLIENTS) {
      for (uint32_t k = 0u; k < secs[si].count; k++) {
        uint32_t cid = 0u, sid = 0u, sgen = 0u, cflags = 0u;
        uint64_t rsvd = 0ULL, comp_off = 0ULL, comp_len = 0ULL, comp_mask = 0ULL;
        uint32_t comp_sc = 0u;
        uint32_t comp_gen[KMTL_MAX_COMPLETION_SLOTS] = {0};
        if (!kmst_r_u32(&r, &cid) || !kmst_r_u32(&r, &sid) || !kmst_r_u32(&r, &sgen) ||
            !kmst_r_u32(&r, &cflags) || !kmst_r_u64(&r, &rsvd)) {
          ok = false; break;
        }
        (void)sgen;
        (void)rsvd;
        bool has_cp = (cflags & 8u) != 0u;
        if (has_cp) {
          if (!kmst_r_u64(&r, &comp_off) || !kmst_r_u64(&r, &comp_len) ||
              !kmst_r_u32(&r, &comp_sc) || !kmst_r_u64(&r, &comp_mask) ||
              !kmst_r_bytes(&r, comp_gen, sizeof(comp_gen))) {
            ok = false; break;
          }
        }
        if ((cflags & 1u) != 0u || (filter_slot && sid != target_slot) || cid == 0u) continue;
        if (find_pf_client(clients, client_cnt, cid) != NULL) {
          kmst_rst_set_err(err_buf, err_cap, "duplicate client id on KMST restore");
          ok = false; break;
        }
        if (client_cnt >= w->quotas.max_clients) {
          kmst_rst_set_err(err_buf, err_cap, "restored clients exceed max_clients quota");
          ok = false; break;
        }
        if (has_cp) {
          uint64_t comp_align = (uint64_t)_Alignof(struct kmtl_queue_completion);
          uint64_t min_comp = (uint64_t)comp_sc * (uint64_t)KMTL_COMPLETION_SLOT_SIZE;
          if (comp_len == 0ULL || comp_off > w->shm_size || comp_len > w->shm_size - comp_off ||
              comp_sc == 0u || comp_sc > KMTL_MAX_COMPLETION_SLOTS ||
              min_comp > comp_len || (comp_off & (comp_align - 1ULL)) != 0ULL ||
              !kmtl_shm_reserve(&tmp_shm, comp_off, comp_len)) {
            kmst_rst_set_err(err_buf, err_cap, "invalid completion page SHM range on restore");
            ok = false; break;
          }
        }
        if (client_cnt == client_cap) {
          size_t ncap = 0u;
          pf_client_t *nc = (pf_client_t *)kmtl_safe_grow_array(
              clients, client_cap, 16u, sizeof(*nc), &ncap, true);
          if (!nc) { ok = false; break; }
          clients = nc;
          client_cap = ncap;
        }
        clients[client_cnt++] = (pf_client_t){
            .client_id = cid,
            .comp_len = has_cp ? comp_len : 0ULL,
            .comp_slot_count = has_cp ? comp_sc : 0u,
        };
      }
      if (ok && r.pos != r.len) ok = false;
    } else if (secs[si].type == KMST_SEC_LIB_BLOBS) {
      if (lblob_cnt > KMST_CORE_MAX_TABLE_ENTRIES - secs[si].count) { ok = false; break; }
      if (secs[si].count > 0u) {
        rst_lib_blob_t *nlb = (rst_lib_blob_t *)realloc(
            lblobs, (lblob_cnt + secs[si].count) * sizeof(*nlb));
        if (!nlb) { ok = false; break; }
        lblobs = nlb;
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          rst_lib_blob_t lb;
          memset(&lb, 0, sizeof(lb));
          uint64_t plen = 0ULL;
          if (!kmst_r_bytes(&r, lb.sha, KMST_SHA256_LEN) || !kmst_r_u32(&r, &lb.kind) ||
              !kmst_r_u64(&r, &plen) || plen > (uint64_t)(r.len - r.pos) ||
              !kmst_r_slice(&r, (size_t)plen, &lb.data)) {
            ok = false; break;
          }
          lb.len = (size_t)plen;
          uint8_t calc_sha[KMST_SHA256_LEN];
          kmst_sha256_tagged(lb.kind, lb.data, lb.len, calc_sha);
          if (memcmp(calc_sha, lb.sha, KMST_SHA256_LEN) != 0) {
            kmst_rst_set_err(err_buf, err_cap, "library blob sha256 mismatch on restore");
            ok = false; break;
          }
          lblobs[lblob_cnt++] = lb;
        }
      }
      if (ok && r.pos != r.len) ok = false;
    } else if (secs[si].type == KMST_SEC_FN_SPECS) {
      if (fspec_cnt > KMST_CORE_MAX_TABLE_ENTRIES - secs[si].count) { ok = false; break; }
      if (secs[si].count > 0u) {
        rst_fn_spec_t *nfs = (rst_fn_spec_t *)realloc(
            fspecs, (fspec_cnt + secs[si].count) * sizeof(*nfs));
        if (!nfs) { ok = false; break; }
        fspecs = nfs;
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          rst_fn_spec_t fs;
          memset(&fs, 0, sizeof(fs));
          uint64_t plen = 0ULL;
          if (!kmst_r_bytes(&r, fs.sha, KMST_SHA256_LEN) ||
              !kmst_r_bytes(&r, fs.lib_sha, KMST_SHA256_LEN) ||
              !kmst_r_str_copy(&r, fs.name, sizeof(fs.name)) ||
              !kmst_r_u64(&r, &plen) || plen > (uint64_t)(r.len - r.pos) ||
              !kmst_r_slice(&r, (size_t)plen, &fs.payload)) {
            ok = false; break;
          }
          fs.payload_len = (size_t)plen;
          uint32_t fn_tag = 0x10u;
          uint8_t calc_fsha[KMST_SHA256_LEN];
          kmst_sha256_ctx_t sctx;
          kmst_sha256_init(&sctx);
          kmst_sha256_update(&sctx, &fn_tag, sizeof(fn_tag));
          kmst_sha256_update(&sctx, fs.lib_sha, KMST_SHA256_LEN);
          if (fs.payload && fs.payload_len > 0u) {
            kmst_sha256_update(&sctx, fs.payload, fs.payload_len);
          }
          kmst_sha256_final(&sctx, calc_fsha);
          if (memcmp(calc_fsha, fs.sha, KMST_SHA256_LEN) != 0) {
            kmst_rst_set_err(err_buf, err_cap, "function spec sha256 mismatch on restore");
            ok = false; break;
          }
          fspecs[fspec_cnt++] = fs;
        }
      }
      if (ok && r.pos != r.len) ok = false;
    }
  }

  /* Preflight Pass 2: Validate all objects, quotas, SHM ranges, and cross-client alias grants. */
  static const uint32_t kPfOrder[] = {
      KMST_SEC_LIBRARIES,
      KMST_SEC_FUNCTIONS,
      KMST_SEC_COMPUTE_PSOS,
      KMST_SEC_QUEUES,
      KMST_SEC_BUFFERS,
      KMST_SEC_DISPLAY,
      KMST_SEC_SURFACES,
      KMST_SEC_TEXTURES,
      KMST_SEC_SAMPLERS,
      KMST_SEC_DEPTH_STENC,
      KMST_SEC_RENDER_PSOS,
      KMST_SEC_EVENTS,
      KMST_SEC_IOSURFACES,
  };

  for (size_t oi = 0u; oi < sizeof(kPfOrder) / sizeof(kPfOrder[0]) && ok; oi++) {
    uint32_t want = kPfOrder[oi];
    for (uint32_t si = 0u; si < nsecs && ok; si++) {
      if (secs[si].type != want) continue;
      kmst_rd_t r;
      kmst_rd_init(&r, secs[si].data, secs[si].len);

      if (want == KMST_SEC_LIBRARIES) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL;
          uint32_t cid = 0u;
          uint8_t sha[KMST_SHA256_LEN];
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) ||
              !kmst_r_bytes(&r, sha, sizeof(sha))) { ok = false; break; }
          pf_client_t *cl = find_pf_client(clients, client_cnt, cid);
          if (!cl) { if (filter_slot) continue; ok = false; break; }
          if (!pf_u64_set_insert(&handles, h)) { kmst_rst_set_err(err_buf, err_cap, "duplicate handle"); ok = false; break; }
          if (++cl->n_libs > w->quotas.max_libs_per_client) {
            kmst_rst_set_err(err_buf, err_cap, "restored libraries exceed quota"); ok = false; break;
          }
          if (!pf_count_lib_blob(w, lblobs, lblob_cnt, sha, &pf_lib_src_bytes, &pf_lib_bin_bytes,
                                 err_buf, err_cap)) { ok = false; break; }
        }
      } else if (want == KMST_SEC_FUNCTIONS) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL;
          uint32_t cid = 0u;
          uint8_t sha[KMST_SHA256_LEN];
          char name[KMTL_CORE_MAX_FN_NAME + 1u];
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) ||
              !kmst_r_bytes(&r, sha, sizeof(sha)) || !kmst_r_str_copy(&r, name, sizeof(name))) {
            ok = false; break;
          }
          pf_client_t *cl = find_pf_client(clients, client_cnt, cid);
          if (!cl) { if (filter_slot) continue; ok = false; break; }
          if (!pf_u64_set_insert(&handles, h)) { kmst_rst_set_err(err_buf, err_cap, "duplicate handle"); ok = false; break; }
          if (++cl->n_fns > w->quotas.max_fns_per_client) {
            kmst_rst_set_err(err_buf, err_cap, "restored functions exceed quota"); ok = false; break;
          }
          const rst_fn_spec_t *fs = kmst_rst_find_fn(fspecs, fspec_cnt, sha);
          if (!fs) { kmst_rst_set_err(err_buf, err_cap, "unresolved function spec on restore"); ok = false; break; }
          if ((uint64_t)fs->payload_len > fn_cap - pf_fn_bytes) {
            kmst_rst_set_err(err_buf, err_cap, "restored functions exceed byte quota"); ok = false; break;
          }
          pf_fn_bytes += (uint64_t)fs->payload_len;
          if (!pf_count_lib_blob(w, lblobs, lblob_cnt, fs->lib_sha, &pf_lib_src_bytes,
                                 &pf_lib_bin_bytes, err_buf, err_cap)) { ok = false; break; }
        }
      } else if (want == KMST_SEC_COMPUTE_PSOS) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL, max_tg = 0ULL, pflags = 0ULL;
          uint32_t cid = 0u;
          uint8_t fsha[KMST_SHA256_LEN];
          char name[KMTL_CORE_MAX_FN_NAME + 1u];
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) ||
              !kmst_r_bytes(&r, fsha, sizeof(fsha)) || !kmst_r_u64(&r, &max_tg) ||
              !kmst_r_u64(&r, &pflags) || !kmst_r_str_copy(&r, name, sizeof(name))) {
            ok = false; break;
          }
          pf_client_t *cl = find_pf_client(clients, client_cnt, cid);
          if (!cl) { if (filter_slot) continue; ok = false; break; }
          if (!pf_u64_set_insert(&handles, h)) { kmst_rst_set_err(err_buf, err_cap, "duplicate handle"); ok = false; break; }
          if (++cl->n_psos > w->quotas.max_psos_per_client) {
            kmst_rst_set_err(err_buf, err_cap, "restored compute pipelines exceed quota"); ok = false; break;
          }
          const rst_fn_spec_t *fs = kmst_rst_find_fn(fspecs, fspec_cnt, fsha);
          if (!fs) { kmst_rst_set_err(err_buf, err_cap, "unresolved compute PSO function spec"); ok = false; break; }
          if ((uint64_t)fs->payload_len > fn_cap - pf_fn_bytes) {
            kmst_rst_set_err(err_buf, err_cap, "restored compute PSO function bytes exceed quota"); ok = false; break;
          }
          pf_fn_bytes += (uint64_t)fs->payload_len;
          if (!pf_count_lib_blob(w, lblobs, lblob_cnt, fs->lib_sha, &pf_lib_src_bytes,
                                 &pf_lib_bin_bytes, err_buf, err_cap)) { ok = false; break; }
        }
      } else if (want == KMST_SEC_QUEUES) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL, sub = 0ULL, comp = 0ULL, ferr = 0ULL, st_ns = 0ULL, en_ns = 0ULL;
          uint32_t cid = 0u, cs_idx = 0u, cs_gen = 0u, ecnt = 0u;
          kmtl_core_seq_timing_t timings[64];
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_u32(&r, &cs_idx) ||
              !kmst_r_u32(&r, &cs_gen) || !kmst_r_u64(&r, &sub) || !kmst_r_u64(&r, &comp) ||
              !kmst_r_u64(&r, &ferr) || !kmst_r_u64(&r, &st_ns) || !kmst_r_u64(&r, &en_ns) ||
              !kmst_r_bytes(&r, timings, sizeof(timings)) || !kmst_r_u32(&r, &ecnt) || ecnt > 64u) {
            ok = false; break;
          }
          for (uint32_t ei = 0u; ei < ecnt; ei++) {
            uint64_t eseq = 0ULL;
            char emsg[256];
            if (!kmst_r_u64(&r, &eseq) || !kmst_r_str_copy(&r, emsg, sizeof(emsg))) {
              ok = false; break;
            }
          }
          if (!ok) break;
          pf_client_t *cl = find_pf_client(clients, client_cnt, cid);
          if (!cl) { if (filter_slot) continue; ok = false; break; }
          if (!pf_u64_set_insert(&handles, h)) { kmst_rst_set_err(err_buf, err_cap, "duplicate handle"); ok = false; break; }
          if (++cl->n_queues > w->quotas.max_queues_per_client) {
            kmst_rst_set_err(err_buf, err_cap, "restored queues exceed quota"); ok = false; break;
          }
          if (cs_idx != 0u) {
            if (cl->comp_len == 0ULL || cs_idx > cl->comp_slot_count ||
                cs_idx > KMTL_MAX_COMPLETION_SLOTS || cs_gen == 0u ||
                (uint64_t)cs_idx * KMTL_COMPLETION_SLOT_SIZE > cl->comp_len ||
                (cl->comp_used_mask & (1ULL << (cs_idx - 1u))) != 0ULL) {
              kmst_rst_set_err(err_buf, err_cap, "invalid or duplicate queue completion slot on restore");
              ok = false; break;
            }
            cl->comp_used_mask |= (1ULL << (cs_idx - 1u));
          }
        }
      } else if (want == KMST_SEC_BUFFERS) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL, opts = 0ULL, shm_off = 0ULL, aligned = 0ULL, req_len = 0ULL;
          uint64_t data_len = 0ULL;
          uint32_t cid = 0u, sid = 0u, is_priv = 0u;
          uint8_t dkind = 0u;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_u32(&r, &sid) ||
              !kmst_r_u32(&r, &is_priv) || !kmst_r_u64(&r, &opts) || !kmst_r_u64(&r, &shm_off) ||
              !kmst_r_u64(&r, &aligned) || !kmst_r_u64(&r, &req_len) ||
              !kmst_r_u8(&r, &dkind) || !kmst_r_u64(&r, &data_len)) {
            ok = false; break;
          }
          const uint8_t *raw_data = NULL;
          if (dkind == KMST_DATA_RAW) {
            if (data_len != aligned || data_len > (uint64_t)(r.len - r.pos) ||
                !kmst_r_slice(&r, (size_t)data_len, &raw_data)) { ok = false; break; }
          } else if (dkind != KMST_DATA_NONE && dkind != KMST_DATA_ZERO) {
            ok = false; break;
          }
          if (filter_slot && sid != target_slot) continue;
          if (aligned == 0ULL || req_len == 0ULL || req_len > aligned) {
            kmst_rst_set_err(err_buf, err_cap, "invalid buffer requested_len > aligned_len on restore");
            ok = false; break;
          }
          pf_client_t *cl = find_pf_client(clients, client_cnt, cid);
          if (!cl) { if (filter_slot) continue; ok = false; break; }
          if (!pf_u64_set_insert(&handles, h)) { kmst_rst_set_err(err_buf, err_cap, "duplicate handle"); ok = false; break; }
          if (++cl->n_bufs > w->quotas.max_buffers_per_client) {
            kmst_rst_set_err(err_buf, err_cap, "restored buffers exceed per-client quota"); ok = false; break;
          }
          if (is_priv) {
            if (aligned > w->quotas.max_vram_bytes || pf_vram > w->quotas.max_vram_bytes - aligned) {
              kmst_rst_set_err(err_buf, err_cap, "restored buffers exceed max_vram_bytes quota"); ok = false; break;
            }
            pf_vram += aligned;
          } else {
            uint64_t shm_len = aligned;
            for (size_t mi = 0u; mi < bmeta_cnt; mi++) {
              if (bmetas[mi].handle == h && bmetas[mi].client_id == cid &&
                  bmetas[mi].shm_len >= aligned) {
                shm_len = bmetas[mi].shm_len;
                break;
              }
            }
            if (shm_off > w->shm_size || shm_len > w->shm_size - shm_off ||
                !kmtl_shm_reserve(&tmp_shm, shm_off, shm_len)) {
              kmst_rst_set_err(err_buf, err_cap, "invalid or overlapping buffer SHM range on restore");
              ok = false; break;
            }
          }
        }
      } else if (want == KMST_SEC_TEXTURES) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL;
          uint32_t cid = 0u, rflags = 0u;
          struct kmtl_texture_desc td;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_u32(&r, &rflags) ||
              !kmst_r_bytes(&r, &td, sizeof(td))) {
            ok = false; break;
          }
          pf_client_t *cl = find_pf_client(clients, client_cnt, cid);
          if (!cl) {
            if (!filter_slot) { ok = false; break; }
            if (!pf_skip_tex_subimgs(&r, NULL, false, err_buf, err_cap)) { ok = false; break; }
            continue;
          }
          bool is_det = (rflags & KMST_TEX_FLAG_DETACH) != 0u;
          bool is_view = !is_det &&
                         ((rflags & KMST_TEX_FLAG_VIEW) != 0u ||
                          (td.flags & KMTL_TEX_DESC_FLAG_VIEW) != 0u);
          bool is_alias = !is_det && (rflags & KMST_TEX_FLAG_ALIAS) != 0u;
          if (!is_det) {
            if (!pf_u64_set_insert(&handles, h)) {
              kmst_rst_set_err(err_buf, err_cap, "duplicate texture handle"); ok = false; break;
            }
            if (++cl->n_texs > w->quotas.max_textures_per_client) {
              kmst_rst_set_err(err_buf, err_cap, "restored textures exceed per-client quota"); ok = false; break;
            }
          } else if (find_pf_tex(texs, tex_cnt, h, cid, true) != NULL) {
            kmst_rst_set_err(err_buf, err_cap, "duplicate detached texture backing id"); ok = false; break;
          }
          uint64_t root_h = h;
          uint32_t root_cid = cid;
          uint32_t root_usage = td.usage;
          if (is_view) {
            uint32_t lookup_cid = is_alias ? 0u : cid;
            pf_tex_t *par = find_pf_tex(texs, tex_cnt, td.parent_handle, lookup_cid, false);
            if (!par) par = find_pf_tex(texs, tex_cnt, td.parent_handle, lookup_cid, true);
            if (!par) {
              kmst_rst_set_err(err_buf, err_cap, "missing parent texture for view on restore");
              ok = false; break;
            }
            struct kmtl_texture_desc vcheck = td;
            if (!kmtl_texture_validate_view_desc(&par->desc, &vcheck)) {
              kmst_rst_set_err(err_buf, err_cap, "invalid texture view range or format on restore");
              ok = false; break;
            }
            uint32_t eff_u = 0u;
            if (!kido_vk_iosurf_attenuate_usage(par->root_usage, td.usage, &eff_u)) {
              kmst_rst_set_err(err_buf, err_cap, "texture view widens parent usage on restore");
              ok = false; break;
            }
            td = vcheck;
            root_h = par->root_handle;
            root_cid = par->root_client_id;
            root_usage = eff_u;
          } else if (is_alias) {
            pf_tex_t *par = find_pf_tex(texs, tex_cnt, td.parent_handle, 0u, false);
            if (!par) par = find_pf_tex(texs, tex_cnt, td.parent_handle, 0u, true);
            if (!par || par->is_view || par->is_alias) {
              kmst_rst_set_err(err_buf, err_cap, "missing canonical texture for alias on restore");
              ok = false; break;
            }
            uint32_t eff_u = 0u;
            if (!kido_vk_iosurf_attenuate_usage(par->root_usage, td.usage, &eff_u)) {
              kmst_rst_set_err(err_buf, err_cap, "texture alias usage widens parent grant on restore");
              ok = false; break;
            }
            root_h = par->root_handle;
            root_cid = par->root_client_id;
            root_usage = eff_u;
          } else {
            uint32_t bpp = 0u;
            uint64_t tbytes = 0ULL;
            if (!kmtl_texture_compute_total_bytes(&td, &bpp, &tbytes)) {
              kmst_rst_set_err(err_buf, err_cap, "invalid texture descriptor on restore"); ok = false; break;
            }
            if (tbytes > w->quotas.max_vram_bytes || pf_vram > w->quotas.max_vram_bytes - tbytes) {
              kmst_rst_set_err(err_buf, err_cap, "restored textures exceed max_vram_bytes quota"); ok = false; break;
            }
            pf_vram += tbytes;
          }
          if (!pf_skip_tex_subimgs(&r, &td, !(is_alias || is_view), err_buf, err_cap)) {
            ok = false; break;
          }
          if (tex_cnt == tex_cap) {
            size_t ncap = 0u;
            pf_tex_t *nt = (pf_tex_t *)kmtl_safe_grow_array(
                texs, tex_cap, 32u, sizeof(*nt), &ncap, false);
            if (!nt) { ok = false; break; }
            texs = nt;
            tex_cap = ncap;
          }
          texs[tex_cnt++] = (pf_tex_t){
              .handle = h, .client_id = cid, .root_handle = root_h,
              .root_client_id = root_cid, .root_usage = root_usage,
              .is_detached = is_det, .is_alias = is_alias, .is_view = is_view, .desc = td,
          };
        }
      } else if (want == KMST_SEC_SAMPLERS) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL;
          uint32_t cid = 0u;
          struct kmtl_sampler_desc sd;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_bytes(&r, &sd, sizeof(sd))) {
            ok = false; break;
          }
          pf_client_t *cl = find_pf_client(clients, client_cnt, cid);
          if (!cl) { if (filter_slot) continue; ok = false; break; }
          if (!pf_u64_set_insert(&handles, h)) { kmst_rst_set_err(err_buf, err_cap, "duplicate handle"); ok = false; break; }
          if (++cl->n_samps > w->quotas.max_samplers_per_client) {
            kmst_rst_set_err(err_buf, err_cap, "restored samplers exceed quota"); ok = false; break;
          }
        }
      } else if (want == KMST_SEC_DEPTH_STENC) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL;
          uint32_t cid = 0u;
          struct kmtl_depth_stencil_desc dd;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_bytes(&r, &dd, sizeof(dd))) {
            ok = false; break;
          }
          pf_client_t *cl = find_pf_client(clients, client_cnt, cid);
          if (!cl) { if (filter_slot) continue; ok = false; break; }
          if (!pf_u64_set_insert(&handles, h)) { kmst_rst_set_err(err_buf, err_cap, "duplicate handle"); ok = false; break; }
          if (++cl->n_ds > w->quotas.max_ds_per_client) {
            kmst_rst_set_err(err_buf, err_cap, "restored depth-stencil states exceed quota"); ok = false; break;
          }
        }
      } else if (want == KMST_SEC_RENDER_PSOS) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL, dlen = 0ULL;
          uint32_t cid = 0u;
          uint8_t vsha[KMST_SHA256_LEN], fsha[KMST_SHA256_LEN], has_f = 0u;
          const uint8_t *dp = NULL;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) ||
              !kmst_r_bytes(&r, vsha, sizeof(vsha)) || !kmst_r_u8(&r, &has_f) ||
              !kmst_r_bytes(&r, fsha, sizeof(fsha)) || !kmst_r_u64(&r, &dlen) ||
              dlen > (uint64_t)(r.len - r.pos) || !kmst_r_slice(&r, (size_t)dlen, &dp)) {
            ok = false; break;
          }
          pf_client_t *cl = find_pf_client(clients, client_cnt, cid);
          if (!cl) { if (filter_slot) continue; ok = false; break; }
          if (!pf_u64_set_insert(&handles, h)) { kmst_rst_set_err(err_buf, err_cap, "duplicate handle"); ok = false; break; }
          if (++cl->n_rpsos > w->quotas.max_rpsos_per_client) {
            kmst_rst_set_err(err_buf, err_cap, "restored render pipelines exceed quota"); ok = false; break;
          }
          const rst_fn_spec_t *vfs = kmst_rst_find_fn(fspecs, fspec_cnt, vsha);
          const rst_fn_spec_t *ffs = has_f ? kmst_rst_find_fn(fspecs, fspec_cnt, fsha) : NULL;
          if (!vfs || (has_f && !ffs)) {
            kmst_rst_set_err(err_buf, err_cap, "unresolved render PSO shader spec on restore");
            ok = false; break;
          }
          if (ffs && ffs->payload_len > SIZE_MAX - vfs->payload_len) { ok = false; break; }
          uint64_t rfn_add = (uint64_t)vfs->payload_len + (uint64_t)(ffs ? ffs->payload_len : 0u);
          if (rfn_add > fn_cap - pf_fn_bytes) {
            kmst_rst_set_err(err_buf, err_cap, "restored render PSO function bytes exceed quota");
            ok = false; break;
          }
          pf_fn_bytes += rfn_add;
          if (!pf_count_lib_blob(w, lblobs, lblob_cnt, vfs->lib_sha, &pf_lib_src_bytes,
                                 &pf_lib_bin_bytes, err_buf, err_cap) ||
              (ffs && !pf_count_lib_blob(w, lblobs, lblob_cnt, ffs->lib_sha, &pf_lib_src_bytes,
                                         &pf_lib_bin_bytes, err_buf, err_cap))) {
            ok = false; break;
          }
        }
      } else if (want == KMST_SEC_DISPLAY) {
        if (secs[si].count >= 1u) {
          uint32_t has_disp = 0u, bw = 0u, bh = 0u, ww = 0u, wh = 0u, sm = 0u;
          uint64_t pseq = 0ULL;
          if (!kmst_r_u32(&r, &has_disp) || !kmst_r_u32(&r, &bw) || !kmst_r_u32(&r, &bh) ||
              !kmst_r_u32(&r, &ww) || !kmst_r_u32(&r, &wh) || !kmst_r_u32(&r, &sm) ||
              !kmst_r_u64(&r, &pseq)) {
            kmst_rst_set_err(err_buf, err_cap, "truncated display section on restore"); ok = false; break;
          }
        }
      } else if (want == KMST_SEC_SURFACES) {
        for (uint32_t k = 0u; k < secs[si].count && ok; k++) {
          uint64_t sh = 0ULL, next_did = 0ULL;
          uint32_t cid = 0u, sw = 0u, shh = 0u, pfmt = 0u, dcnt = 0u, sflags = 0u;
          uint32_t gen = 0u, cur = 0u;
          if (!kmst_r_u64(&r, &sh) || !kmst_r_u32(&r, &cid) || !kmst_r_u32(&r, &sw) ||
              !kmst_r_u32(&r, &shh) || !kmst_r_u32(&r, &pfmt) || !kmst_r_u32(&r, &dcnt) ||
              !kmst_r_u32(&r, &sflags) || !kmst_r_u32(&r, &gen) ||
              !kmst_r_u64(&r, &next_did) || !kmst_r_u32(&r, &cur)) {
            kmst_rst_set_err(err_buf, err_cap, "truncated surface record on restore"); ok = false; break;
          }
          if (dcnt < 2u || dcnt > KMTL_MAX_SWAPCHAIN_DRAWABLES ||
              sw == 0u || sw > KMTL_SURFACE_MAX_DIM ||
              shh == 0u || shh > KMTL_SURFACE_MAX_DIM ||
              !kmtl_surface_valid_pixel_format(pfmt)) {
            kmst_rst_set_err(err_buf, err_cap, "invalid surface descriptor on restore"); ok = false; break;
          }
          pf_client_t *cl = find_pf_client(clients, client_cnt, cid);
          if (cl) {
            if (!pf_u64_set_insert(&handles, sh)) {
              kmst_rst_set_err(err_buf, err_cap, "duplicate surface handle on restore"); ok = false; break;
            }
            if (++cl->n_surfs > KMTL_MAX_SURFACES_PER_CLIENT) {
              kmst_rst_set_err(err_buf, err_cap, "restored surfaces exceed quota"); ok = false; break;
            }
          } else if (!filter_slot) {
            ok = false; break;
          }
          struct kmtl_texture_desc dtd;
          memset(&dtd, 0, sizeof(dtd));
          dtd.texture_type = 2u;
          dtd.pixel_format = pfmt;
          dtd.width = sw;
          dtd.height = shh;
          dtd.depth = 1u;
          dtd.mipmap_level_count = 1u;
          dtd.sample_count = 1u;
          dtd.array_length = 1u;
          uint32_t dbpp = 0u;
          uint64_t dbytes = 0ULL;
          if (!kmtl_texture_compute_total_bytes(&dtd, &dbpp, &dbytes)) { ok = false; break; }
          for (uint32_t d = 0u; d < dcnt && ok; d++) {
            uint64_t th = 0ULL, did = 0ULL;
            uint32_t st = 0u, sgen = 0u;
            if (!kmst_r_u64(&r, &th) || !kmst_r_u64(&r, &did) ||
                !kmst_r_u32(&r, &st) || !kmst_r_u32(&r, &sgen)) {
              ok = false; break;
            }
            if (cl) {
              if (!pf_u64_set_insert(&handles, th)) {
                kmst_rst_set_err(err_buf, err_cap, "duplicate swapchain texture handle on restore");
                ok = false; break;
              }
              if (dbytes > w->quotas.max_vram_bytes || pf_vram > w->quotas.max_vram_bytes - dbytes) {
                kmst_rst_set_err(err_buf, err_cap, "restored surface drawables exceed VRAM quota");
                ok = false; break;
              }
              pf_vram += dbytes;
              if (tex_cnt == tex_cap) {
                size_t ncap = 0u;
                pf_tex_t *nt = (pf_tex_t *)kmtl_safe_grow_array(
                    texs, tex_cap, 32u, sizeof(*nt), &ncap, false);
                if (!nt) { ok = false; break; }
                texs = nt;
                tex_cap = ncap;
              }
              struct kmtl_texture_desc s_dtd = dtd;
              s_dtd.usage = (sflags & 1u) ? 0x05u : 0x07u;
              texs[tex_cnt++] = (pf_tex_t){
                  .handle = th, .client_id = cid, .root_handle = th,
                  .root_client_id = cid, .root_usage = s_dtd.usage,
                  .is_detached = false, .is_alias = false, .is_view = false, .desc = s_dtd,
              };
            }
            if (!pf_skip_tex_subimgs(&r, cl ? &dtd : NULL, cl != NULL, err_buf, err_cap)) {
              ok = false; break;
            }
          }
        }
      } else if (want == KMST_SEC_EVENTS) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint64_t h = 0ULL, sval = 0ULL;
          uint32_t cid = 0u;
          if (!kmst_r_u64(&r, &h) || !kmst_r_u32(&r, &cid) || !kmst_r_u64(&r, &sval)) {
            ok = false; break;
          }
          pf_client_t *cl = find_pf_client(clients, client_cnt, cid);
          if (!cl) { if (filter_slot) continue; ok = false; break; }
          if (!pf_u64_set_insert(&handles, h)) { kmst_rst_set_err(err_buf, err_cap, "duplicate event handle"); ok = false; break; }
          if (++cl->n_events > 256u) {
            kmst_rst_set_err(err_buf, err_cap, "restored events exceed quota"); ok = false; break;
          }
        }
      } else if (want == KMST_SEC_IOSURFACES) {
        for (uint32_t k = 0u; k < secs[si].count; k++) {
          uint8_t tok[KMTL_IOSURFACE_TOKEN_LEN];
          uint64_t canon_h = 0ULL;
          uint32_t bpr = 0u, flags = 0u, hcnt = 0u;
          if (!kmst_r_bytes(&r, tok, sizeof(tok)) || !kmst_r_u64(&r, &canon_h) ||
              !kmst_r_u32(&r, &bpr) || !kmst_r_u32(&r, &flags) ||
              !kmst_r_u32(&r, &hcnt) || hcnt == 0u || hcnt > 256u) {
            kmst_rst_set_err(err_buf, err_cap, "invalid iosurface entry on restore"); ok = false; break;
          }
          bool tok_nz = false;
          for (size_t ti = 0u; ti < sizeof(tok); ti++) tok_nz |= (tok[ti] != 0u);
          if (!tok_nz) {
            kmst_rst_set_err(err_buf, err_cap, "zero iosurface token on restore"); ok = false; break;
          }
          pf_tex_t *ct = find_pf_tex(texs, tex_cnt, canon_h, 0u, false);
          if (!ct) ct = find_pf_tex(texs, tex_cnt, canon_h, 0u, true);
          if (!ct || ct->is_view || ct->is_alias) {
            if (!filter_slot) {
              kmst_rst_set_err(err_buf, err_cap, "missing canonical texture for iosurface entry");
              ok = false; break;
            }
          }
          const rst_iosurf_grant_t *ig = kmst_rst_find_igrant(igrants, igrant_cnt, tok);
          uint32_t g_usage = ct ? ct->root_usage : 0u;
          uint32_t g_fmt = ct ? ct->desc.pixel_format : 0u;
          uint32_t g_type = ct ? ct->desc.texture_type : 0u;
          uint32_t g_bl = 0u;
          uint32_t g_lc = ct ? (ct->desc.mipmap_level_count ? ct->desc.mipmap_level_count : 1u) : 1u;
          uint32_t g_bs = 0u;
          uint32_t g_sc = ct ? kmtl_texture_slice_count(&ct->desc) : 1u;
          if (ig && ct) {
            uint32_t att_u = 0u;
            if (!kido_vk_iosurf_attenuate_usage(ct->root_usage, ig->usage, &att_u)) {
              kmst_rst_set_err(err_buf, err_cap, "iosurface grant widens canonical usage on restore");
              ok = false; break;
            }
            uint32_t cmips = ct->desc.mipmap_level_count ? ct->desc.mipmap_level_count : 1u;
            uint32_t cslices = kmtl_texture_slice_count(&ct->desc);
            if (ig->level_count == 0u || ig->slice_count == 0u ||
                ig->base_level > cmips || ig->level_count > cmips - ig->base_level ||
                ig->base_slice > cslices || ig->slice_count > cslices - ig->base_slice) {
              kmst_rst_set_err(err_buf, err_cap, "iosurface grant range out of bounds on restore");
              ok = false; break;
            }
            g_usage = att_u;
            g_fmt = ig->pixel_format;
            g_type = ig->texture_type;
            g_bl = ig->base_level;
            g_lc = ig->level_count;
            g_bs = ig->base_slice;
            g_sc = ig->slice_count;
          }
          if (ct) {
            if (w->iosurfaces.max_global > 0u && seen_isurf_cnt >= w->iosurfaces.max_global) {
              kmst_rst_set_err(err_buf, err_cap, "restored iosurfaces exceed global limit");
              ok = false; break;
            }
            for (size_t si2 = 0u; si2 < seen_isurf_cnt; si2++) {
              if (memcmp(seen_isurfs[si2].token, tok, sizeof(tok)) == 0) {
                kmst_rst_set_err(err_buf, err_cap, "duplicate iosurface token on restore");
                ok = false; break;
              }
              if (seen_isurfs[si2].canon_handle == ct->handle &&
                  seen_isurfs[si2].meta.usage == g_usage &&
                  seen_isurfs[si2].meta.pixel_format == g_fmt &&
                  seen_isurfs[si2].meta.texture_type == g_type &&
                  seen_isurfs[si2].meta.base_level == g_bl &&
                  seen_isurfs[si2].meta.level_count == g_lc &&
                  seen_isurfs[si2].meta.base_slice == g_bs &&
                  seen_isurfs[si2].meta.slice_count == g_sc &&
                  seen_isurfs[si2].meta.flags == flags) {
                kmst_rst_set_err(err_buf, err_cap, "duplicate iosurface grant on restore");
                ok = false; break;
              }
            }
            if (!ok) break;
            if (seen_isurf_cnt == seen_isurf_cap) {
              size_t ncap = 0u;
              pf_iosurf_seen_t *ns = (pf_iosurf_seen_t *)kmtl_safe_grow_array(
                  seen_isurfs, seen_isurf_cap, 16u, sizeof(*ns), &ncap, false);
              if (!ns) { ok = false; break; }
              seen_isurfs = ns;
              seen_isurf_cap = ncap;
            }
            pf_iosurf_seen_t *se = &seen_isurfs[seen_isurf_cnt++];
            memset(se, 0, sizeof(*se));
            memcpy(se->token, tok, sizeof(tok));
            se->canon_handle = ct->handle;
            se->meta.usage = g_usage;
            se->meta.pixel_format = g_fmt;
            se->meta.texture_type = g_type;
            se->meta.base_level = g_bl;
            se->meta.level_count = g_lc;
            se->meta.base_slice = g_bs;
            se->meta.slice_count = g_sc;
            se->meta.flags = flags;
          }
          uint64_t entry_holders[256];
          uint32_t entry_hcnt = 0u;
          for (uint32_t j = 0u; j < hcnt && ok; j++) {
            uint64_t hh = 0ULL;
            uint32_t hcid = 0u;
            if (!kmst_r_u64(&r, &hh) || !kmst_r_u32(&r, &hcid)) { ok = false; break; }
            for (uint32_t dj = 0u; dj < entry_hcnt; dj++) {
              if (entry_holders[dj] == hh) {
                kmst_rst_set_err(err_buf, err_cap, "duplicate iosurface holder handle on restore");
                ok = false; break;
              }
            }
            if (!ok) break;
            entry_holders[entry_hcnt++] = hh;
            if (!ct) continue;
            pf_tex_t *ht = find_pf_tex(texs, tex_cnt, hh, hcid, false);
            if (!ht) {
              if (filter_slot) continue;
              kmst_rst_set_err(err_buf, err_cap, "missing iosurface holder texture on restore");
              ok = false; break;
            }
            if (ht->root_handle != ct->handle) {
              kmst_rst_set_err(err_buf, err_cap, "iosurface holder backing mismatch on restore");
              ok = false; break;
            }
            if (grant_cnt == grant_cap) {
              size_t ncap = 0u;
              pf_iosurf_grant_t *ng = (pf_iosurf_grant_t *)kmtl_safe_grow_array(
                  grants, grant_cap, 16u, sizeof(*ng), &ncap, false);
              if (!ng) { ok = false; break; }
              grants = ng;
              grant_cap = ncap;
            }
            grants[grant_cnt++] = (pf_iosurf_grant_t){
                .alias_handle = hh,
                .alias_cid = hcid,
                .canon_handle = ct->handle,
                .grant_usage = g_usage,
                .pixel_format = g_fmt,
                .texture_type = g_type,
                .base_level = g_bl,
                .level_count = g_lc,
                .base_slice = g_bs,
                .slice_count = g_sc,
            };
          }
        }
      }

      if (ok && r.pos != r.len) {
        kmst_rst_set_err(err_buf, err_cap, "trailing bytes in KMST section on restore");
        ok = false;
      }
    }
  }

  /* Enforce IOSurface grant authorization for EVERY cross-client texture alias/view BEFORE reset. */
  for (size_t i = 0u; i < tex_cnt && ok; i++) {
    if ((!texs[i].is_alias && !texs[i].is_view) || texs[i].client_id == texs[i].root_client_id) {
      continue;
    }
    bool granted = false;
    uint32_t tbl = texs[i].is_view ? texs[i].desc.base_level : 0u;
    uint32_t tlc = texs[i].desc.level_count
                       ? texs[i].desc.level_count
                       : (texs[i].desc.mipmap_level_count ? texs[i].desc.mipmap_level_count : 1u);
    uint32_t tbs = texs[i].is_view ? texs[i].desc.base_slice : 0u;
    uint32_t tsc = texs[i].desc.slice_count ? texs[i].desc.slice_count
                                            : kmtl_texture_slice_count(&texs[i].desc);
    for (size_t g = 0u; g < grant_cnt; g++) {
      bool holder_match = texs[i].is_view
                              ? (grants[g].alias_cid == texs[i].client_id &&
                                 grants[g].canon_handle == texs[i].root_handle)
                              : (grants[g].alias_handle == texs[i].handle &&
                                 grants[g].alias_cid == texs[i].client_id &&
                                 grants[g].canon_handle == texs[i].root_handle);
      if (holder_match) {
        uint32_t eff_u = 0u;
        bool range_ok = (tbl >= grants[g].base_level &&
                         tbl - grants[g].base_level <= grants[g].level_count &&
                         tlc <= grants[g].level_count - (tbl - grants[g].base_level) &&
                         tbs >= grants[g].base_slice &&
                         tbs - grants[g].base_slice <= grants[g].slice_count &&
                         tsc <= grants[g].slice_count - (tbs - grants[g].base_slice));
        if (range_ok &&
            kido_vk_iosurf_attenuate_usage(grants[g].grant_usage, texs[i].desc.usage, &eff_u)) {
          granted = true;
          break;
        }
      }
    }
    if (!granted) {
      kmst_rst_set_err(err_buf, err_cap, "unauthorized cross-client texture alias without IOSurface grant");
      ok = false;
      break;
    }
  }

  pf_u64_set_free(&handles);
  free(clients);
  free(texs);
  free(grants);
  free(seen_isurfs);
  kmtl_shm_destroy(&tmp_shm);

  if (!ok) {
    free(bmetas);
    free(vmetas);
    free(lblobs);
    free(fspecs);
    free(igrants);
    return false;
  }

  *out_bmetas = bmetas;
  *out_bmeta_cnt = bmeta_cnt;
  *out_vmetas = vmetas;
  *out_vmeta_cnt = vmeta_cnt;
  *out_va_next = va_next;
  *out_slot_next_handle = slot_next_h;
  *out_lblobs = lblobs;
  *out_lblob_cnt = lblob_cnt;
  *out_fspecs = fspecs;
  *out_fspec_cnt = fspec_cnt;
  *out_igrants = igrants;
  *out_igrant_cnt = igrant_cnt;
  return true;
}

