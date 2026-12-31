/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "vk_tg_spec.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#define SPV_MAGIC 0x07230203u
#define SPV_MAX_BOUND 1048576u

#define SPV_OP_NAME 5u
#define SPV_OP_LINE 8u
#define SPV_OP_TYPE_INT 21u
#define SPV_OP_TYPE_FLOAT 22u
#define SPV_OP_TYPE_VECTOR 23u
#define SPV_OP_TYPE_MATRIX 24u
#define SPV_OP_TYPE_ARRAY 28u
#define SPV_OP_TYPE_STRUCT 30u
#define SPV_OP_TYPE_POINTER 32u
#define SPV_OP_CONSTANT 43u
#define SPV_OP_FUNCTION 54u
#define SPV_OP_VARIABLE 59u
#define SPV_OP_LOAD 61u
#define SPV_OP_STORE 62u
#define SPV_OP_COPY_MEMORY 63u
#define SPV_OP_COPY_MEMORY_SIZED 64u
#define SPV_OP_ACCESS_CHAIN 65u
#define SPV_OP_IN_BOUNDS_ACCESS_CHAIN 66u
#define SPV_OP_DECORATE 71u
#define SPV_OP_MEMBER_DECORATE 72u
#define SPV_OP_LIFETIME_START 256u
#define SPV_OP_LIFETIME_STOP 257u

#define SPV_SC_WORKGROUP 4u
#define SPV_DEC_ARRAY_STRIDE 6u
#define SPV_DEC_MATRIX_STRIDE 7u
#define SPV_DEC_OFFSET 35u

enum {
  TY_NONE = 0,
  TY_INT = 1,
  TY_FLOAT = 2,
  TY_VECTOR = 3,
  TY_MATRIX = 4,
  TY_ARRAY = 5,
  TY_STRUCT = 6,
  TY_POINTER = 7,
  TY_CONST_INT = 8,
  TY_WG_VAR = 9,
};

typedef struct {
  uint8_t kind;
  uint32_t a;     /* width / comp_ty / col_ty / elem_ty / pointee / const_ty / ptr_ty */
  uint32_t b;     /* signedness / vec_cnt / mat_cols / len_id / sc / const_val_u32 */
  uint32_t extra; /* array_stride, const word count, or OpVariable word count */
  size_t inst_off;
} spv_id_meta_t;

typedef struct {
  uint32_t struct_tid;
  uint32_t member_idx;
  uint32_t dec;
  uint32_t value;
} spv_member_dec_t;

typedef struct {
  uint32_t *words;
  size_t len;
  size_t cap;
} spv_out_t;

static bool spv_out_push(spv_out_t *o, uint32_t w) {
  if (o->len == o->cap) {
    size_t ncap = o->cap ? o->cap * 2u : 256u;
    if (ncap < o->cap || ncap > KIDO_VK_TG_SPEC_MAX_SPIRV_BYTES / 4u) return false;
    uint32_t *nw = (uint32_t *)realloc(o->words, ncap * sizeof(uint32_t));
    if (!nw) return false;
    o->words = nw;
    o->cap = ncap;
  }
  o->words[o->len++] = w;
  return true;
}

static bool spv_out_append(spv_out_t *o, const uint32_t *src, size_t cnt) {
  for (size_t i = 0; i < cnt; i++) {
    if (!spv_out_push(o, src[i])) return false;
  }
  return true;
}

static bool parse_u32_slot_suffix(const char *s, uint32_t *out_slot) {
  if (!s || s[0] == '\0') return false;
  if (s[0] == '0' && s[1] != '\0') return false;
  uint32_t val = 0u;
  for (size_t i = 0; s[i] != '\0'; i++) {
    if (s[i] < '0' || s[i] > '9') return false;
    uint32_t d = (uint32_t)(s[i] - '0');
    if (val > (UINT32_MAX - d) / 10u) return false;
    val = val * 10u + d;
  }
  if (val >= KMTL_MAX_TG_MEM_SLOTS) return false;
  *out_slot = val;
  return true;
}

/*
 * Match ONLY explicit compiler-emitted dynamic threadgroup variable names that
 * carry the true Metal [[threadgroup(slot)]] index:
 *   - tg_dyn_slot_<slot> (air2-naga and air2-llvm canonical format)
 *   - _kmtl_tg<slot>     (msl2glsl format)
 */
static bool match_dyn_tg_name(const char *name, uint32_t *out_slot) {
  if (!name) return false;
  if (strncmp(name, "tg_dyn_slot_", 12) == 0) return parse_u32_slot_suffix(name + 12, out_slot);
  if (strncmp(name, "_kmtl_tg", 8) == 0) return parse_u32_slot_suffix(name + 8, out_slot);
  return false;
}

static bool decode_spv_name(const uint32_t *words,
                            uint32_t nwords,
                            char *buf,
                            size_t buf_cap,
                            bool *out_truncated) {
  if (out_truncated) *out_truncated = false;
  if (!words || nwords == 0u || !buf || buf_cap == 0u) return false;
  size_t raw_bytes = (size_t)nwords * 4u;
  bool found_nul = false;
  size_t out_len = 0u;
  for (size_t bi = 0; bi < raw_bytes; bi++) {
    uint32_t w = words[bi >> 2];
    char ch = (char)((w >> ((bi & 3u) * 8u)) & 0xFFu);
    if (ch == '\0') {
      found_nul = true;
      break;
    }
    if (out_len + 1u < buf_cap) {
      buf[out_len++] = ch;
    } else if (out_truncated) {
      *out_truncated = true;
    }
  }
  if (!found_nul) return false;
  buf[out_len] = '\0';
  return true;
}

static uint32_t align_up_u32(uint32_t v, uint32_t a) {
  if (a <= 1u) return v;
  uint32_t r = v % a;
  if (r == 0u) return v;
  if (v > UINT32_MAX - (a - r)) return 0u;
  return v + (a - r);
}

static bool spv_int_max_u64(uint32_t width, uint32_t signedness, uint64_t *out_max) {
  if (signedness > 1u) return false;
  switch (width) {
  case 8u:
    *out_max = signedness ? 127ULL : 255ULL;
    return true;
  case 16u:
    *out_max = signedness ? 32767ULL : 65535ULL;
    return true;
  case 32u:
    *out_max = signedness ? (uint64_t)INT32_MAX : (uint64_t)UINT32_MAX;
    return true;
  case 64u:
    *out_max = signedness ? (uint64_t)INT64_MAX : UINT64_MAX;
    return true;
  default:
    return false;
  }
}

static bool decode_spv_positive_int_const_u32(uint32_t width,
                                              uint32_t signedness,
                                              uint32_t wc,
                                              uint32_t lo,
                                              uint32_t hi,
                                              uint32_t *out_val) {
  uint64_t max_val = 0ULL;
  if (!spv_int_max_u64(width, signedness, &max_val)) return false;
  uint64_t val = 0ULL;
  if (width <= 32u) {
    if (wc != 4u) return false;
    val = (uint64_t)lo;
  } else {
    if (wc != 5u) return false;
    val = ((uint64_t)hi << 32) | (uint64_t)lo;
  }
  if (val == 0ULL || val > max_val || val > (uint64_t)UINT32_MAX) return false;
  *out_val = (uint32_t)val;
  return true;
}

static bool round_bytes_to_elem(uint32_t eff,
                                uint32_t elem_bytes,
                                uint32_t *out_elems,
                                uint32_t *out_actual) {
  if (eff == 0u || elem_bytes == 0u) return false;
  uint32_t elems = 1u + (eff - 1u) / elem_bytes;
  if (elems > UINT32_MAX / elem_bytes) return false;
  *out_elems = elems;
  *out_actual = elems * elem_bytes;
  return true;
}

static bool resolve_type_layout(const uint32_t *in_words,
                                size_t n_words,
                                const spv_id_meta_t *meta,
                                uint32_t bound,
                                const spv_member_dec_t *mdecs,
                                size_t n_mdecs,
                                uint32_t tid,
                                uint32_t depth,
                                uint32_t *out_bytes,
                                uint32_t *out_align) {
  if (depth > 8u || tid == 0u || tid >= bound) return false;
  const spv_id_meta_t *m = &meta[tid];
  switch (m->kind) {
  case TY_INT:
    if (m->a != 8u && m->a != 16u && m->a != 32u && m->a != 64u) return false;
    *out_bytes = m->a / 8u;
    *out_align = *out_bytes;
    return true;

  case TY_FLOAT:
    if (m->a != 16u && m->a != 32u && m->a != 64u) return false;
    *out_bytes = m->a / 8u;
    *out_align = *out_bytes;
    return true;

  case TY_VECTOR: {
    uint32_t cb = 0u, ca = 0u;
    if (m->b < 2u || m->b > 16u) return false;
    if (!resolve_type_layout(in_words, n_words, meta, bound, mdecs, n_mdecs, m->a, depth + 1u, &cb,
                             &ca)) {
      return false;
    }
    uint32_t eff_cnt = (m->b == 3u) ? 4u : m->b;
    if (cb == 0u || eff_cnt > UINT32_MAX / cb) return false;
    *out_bytes = eff_cnt * cb;
    *out_align = *out_bytes;
    return true;
  }

  case TY_MATRIX: {
    uint32_t cb = 0u, ca = 0u;
    if (m->b < 2u || m->b > 4u) return false;
    if (!resolve_type_layout(in_words, n_words, meta, bound, mdecs, n_mdecs, m->a, depth + 1u, &cb,
                             &ca)) {
      return false;
    }
    if (cb == 0u || m->b > UINT32_MAX / cb) return false;
    *out_bytes = m->b * cb;
    *out_align = ca;
    return true;
  }

  case TY_ARRAY: {
    uint32_t eb = 0u, ea = 0u;
    if (!resolve_type_layout(in_words, n_words, meta, bound, mdecs, n_mdecs, m->a, depth + 1u, &eb,
                             &ea)) {
      return false;
    }
    if (m->b == 0u || m->b >= bound || meta[m->b].kind != TY_CONST_INT) return false;
    uint32_t cnt = meta[m->b].b;
    if (cnt == 0u) return false;
    uint32_t stride = m->extra ? m->extra : eb;
    if (stride < eb || stride == 0u || cnt > UINT32_MAX / stride) return false;
    *out_bytes = cnt * stride;
    *out_align = ea;
    return true;
  }

  case TY_STRUCT: {
    size_t off = m->inst_off;
    if (off >= n_words) return false;
    uint32_t wc = in_words[off] >> 16;
    if (wc < 2u || wc > n_words - off) return false;
    uint32_t nmemb = wc - 2u;
    if (nmemb == 0u || nmemb > 64u) return false;
    uint32_t cur = 0u;
    uint32_t max_end = 0u;
    uint32_t max_a = 1u;
    for (uint32_t mi = 0u; mi < nmemb; mi++) {
      uint32_t mb = 0u, ma = 0u;
      if (!resolve_type_layout(in_words, n_words, meta, bound, mdecs, n_mdecs,
                               in_words[off + 2u + mi], depth + 1u, &mb, &ma)) {
        return false;
      }
      if (ma > max_a) max_a = ma;
      bool has_explicit_off = false;
      uint32_t explicit_off = 0u;
      for (size_t di = 0u; di < n_mdecs; di++) {
        if (mdecs[di].struct_tid == tid && mdecs[di].member_idx == mi) {
          if (mdecs[di].dec == SPV_DEC_MATRIX_STRIDE) {
            return false;
          }
          if (mdecs[di].dec == SPV_DEC_OFFSET) {
            if (has_explicit_off && explicit_off != mdecs[di].value) return false;
            has_explicit_off = true;
            explicit_off = mdecs[di].value;
          }
        }
      }
      uint32_t m_start = 0u;
      if (has_explicit_off) {
        m_start = explicit_off;
      } else {
        m_start = align_up_u32(cur, ma);
        if (m_start < cur) return false;
      }
      if (mb > UINT32_MAX - m_start) return false;
      uint32_t m_end = m_start + mb;
      cur = m_end;
      if (m_end > max_end) max_end = m_end;
    }
    uint32_t total = align_up_u32(max_end, max_a);
    if (total == 0u) return false;
    *out_bytes = total;
    *out_align = max_a;
    return true;
  }

  default:
    return false;
  }
}

uint32_t kido_vk_tg_spec_quantize_bytes(uint32_t requested_bytes, uint32_t max_wg_bytes) {
  if (requested_bytes == 0u) return 0u;
  if (max_wg_bytes < KIDO_VK_TG_SPEC_MIN_BYTES) return 0u;

  uint32_t req = requested_bytes;
  if (req < KIDO_VK_TG_SPEC_MIN_BYTES) req = KIDO_VK_TG_SPEC_MIN_BYTES;
  if (req > max_wg_bytes) return max_wg_bytes;

  uint32_t q = 0u;
  if (req <= 1024u) {
    q = ((req + 255u) / 256u) * 256u;
  } else {
    q = 2048u;
    while (q < req && q <= (UINT32_MAX >> 1)) {
      q <<= 1;
    }
    if (q < req) q = max_wg_bytes;
  }
  if (q > max_wg_bytes) q = max_wg_bytes;
  if (q < KIDO_VK_TG_SPEC_MIN_BYTES) q = KIDO_VK_TG_SPEC_MIN_BYTES;
  return q;
}

bool kido_vk_tg_spec_inspect(const uint32_t *words,
                             size_t bytes,
                             kido_vk_tg_spec_plan_t *out_plan) {
  if (!out_plan) return false;
  memset(out_plan, 0, sizeof(*out_plan));
  if (!words || bytes < 20u || (bytes & 3u) != 0u || bytes > KIDO_VK_TG_SPEC_MAX_SPIRV_BYTES) {
    return false;
  }
  if (words[0] != SPV_MAGIC) return false;
  uint32_t bound = words[3];
  if (bound == 0u || bound > SPV_MAX_BOUND) return false;

  size_t n = bytes / 4u;
  spv_id_meta_t *meta = (spv_id_meta_t *)calloc(bound, sizeof(*meta));
  uint8_t *name_flags = (uint8_t *)calloc(bound, sizeof(*name_flags));
  uint8_t *name_slot = (uint8_t *)calloc(bound, sizeof(*name_slot));
  uint32_t *wg_vars = NULL;
  size_t n_wg_vars = 0u;
  size_t cap_wg_vars = 0u;
  spv_member_dec_t *mdecs = NULL;
  size_t n_mdecs = 0u;
  size_t cap_mdecs = 0u;
  if (!meta || !name_flags || !name_slot) {
    free(meta);
    free(name_flags);
    free(name_slot);
    return false;
  }

  enum { NF_DYN = 1u << 0, NF_DYN_CONFLICT = 1u << 1 };

  bool valid = true;
  size_t i = 5u;
  while (i < n) {
    uint32_t wc = words[i] >> 16;
    uint32_t op = words[i] & 0xFFFFu;
    if (wc == 0u || wc > n - i) {
      valid = false;
      break;
    }
    if (op == SPV_OP_NAME && wc >= 3u) {
      uint32_t tid = words[i + 1u];
      if (tid > 0u && tid < bound) {
        char nbuf[64];
        bool truncated = false;
        if (!decode_spv_name(&words[i + 2u], wc - 2u, nbuf, sizeof(nbuf), &truncated)) {
          valid = false;
          break;
        }
        uint32_t slot_idx = 0u;
        if (!truncated && match_dyn_tg_name(nbuf, &slot_idx)) {
          if ((name_flags[tid] & NF_DYN) && name_slot[tid] != (uint8_t)slot_idx) {
            name_flags[tid] |= NF_DYN_CONFLICT;
          } else {
            name_flags[tid] |= NF_DYN;
            name_slot[tid] = (uint8_t)slot_idx;
          }
        }
      }
    } else if (op == SPV_OP_TYPE_INT && wc == 4u) {
      uint32_t rid = words[i + 1u];
      if (rid > 0u && rid < bound) {
        meta[rid] = (spv_id_meta_t){
            .kind = TY_INT, .a = words[i + 2u], .b = words[i + 3u], .inst_off = i};
      }
    } else if (op == SPV_OP_TYPE_FLOAT && (wc == 3u || wc == 4u)) {
      uint32_t rid = words[i + 1u];
      if (rid > 0u && rid < bound) {
        meta[rid] = (spv_id_meta_t){.kind = TY_FLOAT, .a = words[i + 2u], .inst_off = i};
      }
    } else if (op == SPV_OP_TYPE_VECTOR && wc == 4u) {
      uint32_t rid = words[i + 1u];
      if (rid > 0u && rid < bound) {
        meta[rid] = (spv_id_meta_t){
            .kind = TY_VECTOR, .a = words[i + 2u], .b = words[i + 3u], .inst_off = i};
      }
    } else if (op == SPV_OP_TYPE_MATRIX && wc == 4u) {
      uint32_t rid = words[i + 1u];
      if (rid > 0u && rid < bound) {
        meta[rid] = (spv_id_meta_t){
            .kind = TY_MATRIX, .a = words[i + 2u], .b = words[i + 3u], .inst_off = i};
      }
    } else if (op == SPV_OP_TYPE_ARRAY && wc == 4u) {
      uint32_t rid = words[i + 1u];
      if (rid > 0u && rid < bound) {
        uint32_t prev_stride = meta[rid].extra;
        meta[rid] = (spv_id_meta_t){
            .kind = TY_ARRAY,
            .a = words[i + 2u],
            .b = words[i + 3u],
            .extra = prev_stride,
            .inst_off = i,
        };
      }
    } else if (op == SPV_OP_TYPE_STRUCT && wc >= 2u) {
      uint32_t rid = words[i + 1u];
      if (rid > 0u && rid < bound) {
        meta[rid] = (spv_id_meta_t){.kind = TY_STRUCT, .inst_off = i};
      }
    } else if (op == SPV_OP_TYPE_POINTER && wc == 4u) {
      uint32_t rid = words[i + 1u];
      if (rid > 0u && rid < bound) {
        meta[rid] = (spv_id_meta_t){
            .kind = TY_POINTER, .a = words[i + 3u], .b = words[i + 2u], .inst_off = i};
      }
    } else if (op == SPV_OP_CONSTANT && (wc == 4u || wc == 5u)) {
      uint32_t res_ty = words[i + 1u];
      uint32_t rid = words[i + 2u];
      if (rid > 0u && rid < bound && res_ty > 0u && res_ty < bound &&
          meta[res_ty].kind == TY_INT) {
        uint32_t width = meta[res_ty].a;
        uint32_t signedness = meta[res_ty].b;
        uint32_t lo = words[i + 3u];
        uint32_t hi = (wc == 5u) ? words[i + 4u] : 0u;
        uint32_t pos_val = 0u;
        if (decode_spv_positive_int_const_u32(width, signedness, wc, lo, hi, &pos_val)) {
          meta[rid] = (spv_id_meta_t){
              .kind = TY_CONST_INT,
              .a = res_ty,
              .b = pos_val,
              .extra = wc,
              .inst_off = i,
          };
        }
      }
    } else if (op == SPV_OP_VARIABLE && wc >= 4u) {
      uint32_t pty = words[i + 1u];
      uint32_t vid = words[i + 2u];
      uint32_t sc = words[i + 3u];
      if (vid > 0u && vid < bound && sc == SPV_SC_WORKGROUP) {
        meta[vid] = (spv_id_meta_t){
            .kind = TY_WG_VAR, .a = pty, .b = sc, .extra = wc, .inst_off = i};
        if (n_wg_vars == cap_wg_vars) {
          size_t ncap = cap_wg_vars ? cap_wg_vars * 2u : 8u;
          uint32_t *nv = (uint32_t *)realloc(wg_vars, ncap * sizeof(*nv));
          if (!nv) {
            valid = false;
            break;
          }
          wg_vars = nv;
          cap_wg_vars = ncap;
        }
        wg_vars[n_wg_vars++] = vid;
      }
    } else if (op == SPV_OP_DECORATE && wc == 4u) {
      uint32_t tid = words[i + 1u];
      uint32_t dec = words[i + 2u];
      if (tid > 0u && tid < bound && dec == SPV_DEC_ARRAY_STRIDE) {
        meta[tid].extra = words[i + 3u];
      }
    } else if (op == SPV_OP_MEMBER_DECORATE && wc == 5u) {
      uint32_t stid = words[i + 1u];
      uint32_t midx = words[i + 2u];
      uint32_t dec = words[i + 3u];
      if (stid > 0u && stid < bound &&
          (dec == SPV_DEC_OFFSET || dec == SPV_DEC_MATRIX_STRIDE)) {
        if (n_mdecs == cap_mdecs) {
          size_t ncap = cap_mdecs ? cap_mdecs * 2u : 16u;
          spv_member_dec_t *nm = (spv_member_dec_t *)realloc(mdecs, ncap * sizeof(*nm));
          if (!nm) {
            valid = false;
            break;
          }
          mdecs = nm;
          cap_mdecs = ncap;
        }
        mdecs[n_mdecs++] = (spv_member_dec_t){
            .struct_tid = stid,
            .member_idx = midx,
            .dec = dec,
            .value = words[i + 4u],
        };
      }
    }
    i += wc;
  }

  if (!valid) {
    free(meta);
    free(name_flags);
    free(name_slot);
    free(wg_vars);
    free(mdecs);
    return false;
  }

  uint64_t static_total = 0ULL;
  bool unresolved_static = false;
  bool plan_rejected = false;
  uint32_t seen_slot_mask = 0u;

  for (size_t wi = 0; wi < n_wg_vars; wi++) {
    uint32_t vid = wg_vars[wi];
    bool is_dyn_named = (name_flags[vid] & NF_DYN) != 0u;
    uint32_t pty = meta[vid].a;
    if (pty == 0u || pty >= bound || meta[pty].kind != TY_POINTER ||
        meta[pty].b != SPV_SC_WORKGROUP) {
      if (is_dyn_named) plan_rejected = true;
      else unresolved_static = true;
      continue;
    }
    uint32_t pointee = meta[pty].a;
    if (pointee == 0u || pointee >= bound) {
      if (is_dyn_named) plan_rejected = true;
      else unresolved_static = true;
      continue;
    }

    bool is_arr = (meta[pointee].kind == TY_ARRAY);
    uint32_t elem_ty = is_arr ? meta[pointee].a : 0u;
    uint32_t len_id = is_arr ? meta[pointee].b : 0u;
    uint32_t var_bytes = 0u;
    uint32_t var_align = 0u;
    uint32_t elem_bytes = 0u;
    uint32_t elem_align = 0u;
    uint32_t orig_elems = 0u;
    uint8_t len_int_width = 0u;
    uint8_t len_int_signedness = 0u;
    bool dyn_layout_ok = false;
    bool size_resolved = false;

    if (is_arr && len_id > 0u && len_id < bound && meta[len_id].kind == TY_CONST_INT &&
        meta[len_id].b > 0u &&
        meta[len_id].a > 0u && meta[len_id].a < bound && meta[meta[len_id].a].kind == TY_INT &&
        meta[len_id].inst_off < meta[pointee].inst_off &&
        meta[pointee].inst_off < meta[pty].inst_off &&
        meta[pty].inst_off < meta[vid].inst_off &&
        resolve_type_layout(words, n, meta, bound, mdecs, n_mdecs, elem_ty, 0u, &elem_bytes,
                            &elem_align)) {
      uint32_t stride = meta[pointee].extra ? meta[pointee].extra : elem_bytes;
      orig_elems = meta[len_id].b;
      if (stride >= elem_bytes && stride > 0u && orig_elems <= UINT32_MAX / stride) {
        elem_bytes = stride;
        var_bytes = orig_elems * stride;
        len_int_width = (uint8_t)meta[meta[len_id].a].a;
        len_int_signedness = (uint8_t)meta[meta[len_id].a].b;
        dyn_layout_ok = true;
        size_resolved = true;
      }
    } else if (resolve_type_layout(words, n, meta, bound, mdecs, n_mdecs, pointee, 0u, &var_bytes,
                                   &var_align)) {
      size_resolved = true;
    }

    if (is_dyn_named) {
      uint32_t slot_idx = name_slot[vid];
      if ((name_flags[vid] & NF_DYN_CONFLICT) != 0u ||
          meta[vid].extra != 4u || /* Reject OpVariable with initializer. */
          !dyn_layout_ok ||
          slot_idx >= KMTL_MAX_TG_MEM_SLOTS ||
          (seen_slot_mask & (1u << slot_idx)) != 0u ||
          out_plan->num_vars >= KMTL_MAX_TG_MEM_SLOTS) {
        plan_rejected = true;
        continue;
      }
      seen_slot_mask |= (1u << slot_idx);
      out_plan->slot_mask |= (1u << slot_idx);
      out_plan->vars[out_plan->num_vars++] = (kido_vk_tg_var_info_t){
          .slot_index = slot_idx,
          .var_id = vid,
          .ptr_ty_id = pty,
          .arr_ty_id = pointee,
          .elem_ty_id = elem_ty,
          .len_const_id = len_id,
          .elem_bytes = elem_bytes,
          .orig_elems = orig_elems,
          .orig_bytes = var_bytes,
          .len_int_width = len_int_width,
          .len_int_signedness = len_int_signedness,
      };
    } else {
      if (!size_resolved) {
        unresolved_static = true;
      } else {
        static_total += (uint64_t)var_bytes;
      }
    }
  }

  if (static_total > (uint64_t)UINT32_MAX) {
    unresolved_static = true;
    out_plan->static_wg_bytes = UINT32_MAX;
  } else {
    out_plan->static_wg_bytes = (uint32_t)static_total;
  }

  if (unresolved_static) {
    out_plan->has_unresolved_static_wg = true;
    out_plan->num_vars = 0u;
    out_plan->slot_mask = 0u;
  } else if (plan_rejected) {
    out_plan->num_vars = 0u;
    out_plan->slot_mask = 0u;
  }

  free(meta);
  free(name_flags);
  free(name_slot);
  free(wg_vars);
  free(mdecs);
  return true;
}

bool kido_vk_tg_spec_needs_growth(const kido_vk_tg_spec_plan_t *plan,
                                  const uint32_t req_bytes[KMTL_MAX_TG_MEM_SLOTS]) {
  if (!plan || !req_bytes || plan->num_vars == 0u) return false;
  for (uint32_t v = 0u; v < plan->num_vars; v++) {
    uint32_t s = plan->vars[v].slot_index;
    if (s < KMTL_MAX_TG_MEM_SLOTS && req_bytes[s] > plan->vars[v].orig_bytes) {
      return true;
    }
  }
  return false;
}

void kido_vk_tg_spec_resolve_key(const kido_vk_tg_spec_plan_t *plan,
                                 const uint32_t req_bytes[KMTL_MAX_TG_MEM_SLOTS],
                                 uint32_t max_wg_bytes,
                                 uint32_t out_eff_bytes[KMTL_MAX_TG_MEM_SLOTS],
                                 bool *out_need_spec) {
  if (out_need_spec) *out_need_spec = false;
  if (out_eff_bytes) memset(out_eff_bytes, 0, KMTL_MAX_TG_MEM_SLOTS * sizeof(uint32_t));
  if (!plan || !req_bytes || !out_eff_bytes || !out_need_spec || plan->num_vars == 0u ||
      plan->has_unresolved_static_wg || max_wg_bytes < KIDO_VK_TG_SPEC_MIN_BYTES) {
    return;
  }

  uint64_t total = (uint64_t)plan->static_wg_bytes;
  if (total > (uint64_t)max_wg_bytes) return;

  uint32_t actual_vals[KMTL_MAX_TG_MEM_SLOTS];
  memset(actual_vals, 0, sizeof(actual_vals));
  bool fit_quantized = true;

  for (uint32_t v = 0u; v < plan->num_vars; v++) {
    const kido_vk_tg_var_info_t *vi = &plan->vars[v];
    uint32_t s = vi->slot_index;
    if (s >= KMTL_MAX_TG_MEM_SLOTS || vi->elem_bytes == 0u) return;
    uint32_t r = req_bytes[s];
    if (r > max_wg_bytes) return;
    uint32_t eff = vi->orig_bytes;
    if (r > 0u) {
      eff = kido_vk_tg_spec_quantize_bytes(r, max_wg_bytes);
      if (eff == 0u) return;
      if (r <= vi->orig_bytes && eff > vi->orig_bytes) {
        eff = vi->orig_bytes;
      }
    }
    uint32_t new_elems = 0u, actual = 0u;
    if (!round_bytes_to_elem(eff, vi->elem_bytes, &new_elems, &actual)) {
      fit_quantized = false;
      break;
    }
    if (vi->len_int_width != 0u) {
      uint64_t max_int = 0ULL;
      if (!spv_int_max_u64(vi->len_int_width, vi->len_int_signedness, &max_int) ||
          (uint64_t)new_elems > max_int) {
        fit_quantized = false;
        break;
      }
    }
    actual_vals[s] = actual;
    total += (uint64_t)actual;
    if (total > (uint64_t)max_wg_bytes) {
      fit_quantized = false;
      break;
    }
  }

  /* If quantized sizes pushed element-rounded total over max_wg_bytes, tighten to 16 B align. */
  if (!fit_quantized) {
    memset(actual_vals, 0, sizeof(actual_vals));
    total = (uint64_t)plan->static_wg_bytes;
    for (uint32_t v = 0u; v < plan->num_vars; v++) {
      const kido_vk_tg_var_info_t *vi = &plan->vars[v];
      uint32_t s = vi->slot_index;
      uint32_t r = req_bytes[s];
      uint32_t eff = vi->orig_bytes;
      if (r > 0u) {
        eff = (r < KIDO_VK_TG_SPEC_MIN_BYTES) ? KIDO_VK_TG_SPEC_MIN_BYTES : align_up_u32(r, 16u);
        if (eff == 0u) return;
        if (r <= vi->orig_bytes && eff > vi->orig_bytes) {
          eff = vi->orig_bytes;
        }
      }
      uint32_t new_elems = 0u, actual = 0u;
      if (!round_bytes_to_elem(eff, vi->elem_bytes, &new_elems, &actual)) return;
      if (vi->len_int_width != 0u) {
        uint64_t max_int = 0ULL;
        if (!spv_int_max_u64(vi->len_int_width, vi->len_int_signedness, &max_int) ||
            (uint64_t)new_elems > max_int) {
          return;
        }
      }
      actual_vals[s] = actual;
      total += (uint64_t)actual;
      if (total > (uint64_t)max_wg_bytes) return;
    }
  }

  bool any_diff = false;
  for (uint32_t v = 0u; v < plan->num_vars; v++) {
    uint32_t s = plan->vars[v].slot_index;
    if (actual_vals[s] != plan->vars[v].orig_bytes) any_diff = true;
    out_eff_bytes[s] = actual_vals[s];
  }

  if (!any_diff) {
    memset(out_eff_bytes, 0, KMTL_MAX_TG_MEM_SLOTS * sizeof(uint32_t));
    return;
  }
  *out_need_spec = true;
}

typedef struct {
  const kido_vk_tg_var_info_t *info;
  uint32_t new_elems;
  uint32_t new_len_id;
  uint32_t new_arr_id;
  uint32_t new_ptr_id;
  uint32_t const_ty_id;
  uint32_t const_wc;
  bool clone_types;
} tg_patch_t;

/*
 * Fail-closed allowlist of SPIR-V opcodes whose words [1, 2] are strictly
 * (ResultType, ResultId). Any unknown or non-result opcode (such as
 * OpCopyMemory, OpCopyMemorySized, OpAtomicStore, OpLifetimeStart/Stop,
 * OpStore, OpImageWrite) returns false so operand scanning starts at word 1.
 */
static bool inst_has_result_type_id(uint32_t op) {
  if ((op >= 41u && op <= 46u) ||  /* OpConstant* */
      (op >= 48u && op <= 52u) ||  /* OpSpecConstant* */
      (op >= 77u && op <= 84u) ||  /* Vector/Composite/CopyObject/Transpose */
      (op >= 109u && op <= 124u) || /* Conversions / Bitcast */
      (op >= 126u && op <= 152u) || /* Arithmetic / Matrix */
      (op >= 154u && op <= 206u) || /* Relational / Logical / Compare / Bit */
      (op >= 229u && op <= 240u)) { /* Atomic RMW (excludes 228 OpAtomicStore) */
    return true;
  }
  switch (op) {
  case 1u:   /* OpUndef */
  case 12u:  /* OpExtInst */
  case 54u:  /* OpFunction */
  case 55u:  /* OpFunctionParameter */
  case 57u:  /* OpFunctionCall */
  case 59u:  /* OpVariable */
  case 60u:  /* OpImageTexelPointer */
  case 61u:  /* OpLoad */
  case 65u:  /* OpAccessChain */
  case 66u:  /* OpInBoundsAccessChain */
  case 67u:  /* OpPtrAccessChain */
  case 68u:  /* OpArrayLength */
  case 70u:  /* OpInBoundsPtrAccessChain */
  case 227u: /* OpAtomicLoad */
  case 245u: /* OpPhi */
    return true;
  default:
    return false;
  }
}

bool kido_vk_spv_specialize_tg_mem(const uint32_t *in_words,
                                   size_t in_bytes,
                                   const kido_vk_tg_spec_plan_t *plan,
                                   const uint32_t target_bytes[KMTL_MAX_TG_MEM_SLOTS],
                                   uint32_t max_wg_bytes,
                                   uint32_t **out_words,
                                   size_t *out_bytes) {
  if (!out_words || !out_bytes) return false;
  *out_words = NULL;
  *out_bytes = 0u;
  if (!in_words || in_bytes < 20u || (in_bytes & 3u) != 0u ||
      in_bytes > KIDO_VK_TG_SPEC_MAX_SPIRV_BYTES || !plan || !target_bytes ||
      plan->num_vars == 0u || plan->has_unresolved_static_wg ||
      max_wg_bytes < KIDO_VK_TG_SPEC_MIN_BYTES) {
    return false;
  }
  if (in_words[0] != SPV_MAGIC) return false;
  uint32_t bound = in_words[3];
  if (bound == 0u || bound > SPV_MAX_BOUND) return false;

  size_t n = in_bytes / 4u;
  uint32_t *ref_cnt = (uint32_t *)calloc(bound, sizeof(uint32_t));
  uint32_t *const_ty = (uint32_t *)calloc(bound, sizeof(uint32_t));
  uint32_t *const_lo = (uint32_t *)calloc(bound, sizeof(uint32_t));
  uint32_t *const_hi = (uint32_t *)calloc(bound, sizeof(uint32_t));
  uint8_t *const_wc = (uint8_t *)calloc(bound, sizeof(uint8_t));
  uint8_t *int_width = (uint8_t *)calloc(bound, sizeof(uint8_t));
  uint8_t *int_signed = (uint8_t *)calloc(bound, sizeof(uint8_t));
  uint8_t *var_unsafe = (uint8_t *)calloc(bound, sizeof(uint8_t));
  if (!ref_cnt || !const_ty || !const_lo || !const_hi || !const_wc || !int_width || !int_signed ||
      !var_unsafe) {
    free(ref_cnt);
    free(const_ty);
    free(const_lo);
    free(const_hi);
    free(const_wc);
    free(int_width);
    free(int_signed);
    free(var_unsafe);
    return false;
  }

  /* Validate instruction stream, count type/const references, and audit Workgroup var uses. */
  bool valid = true;
  bool in_functions = false;
  size_t i = 5u;
  while (i < n) {
    uint32_t wc = in_words[i] >> 16;
    uint32_t op = in_words[i] & 0xFFFFu;
    if (wc == 0u || wc > n - i) {
      valid = false;
      break;
    }
    if (op == SPV_OP_FUNCTION) in_functions = true;

    if (op == SPV_OP_TYPE_INT && wc == 4u) {
      uint32_t rid = in_words[i + 1u];
      uint32_t width = in_words[i + 2u];
      uint32_t sign = in_words[i + 3u];
      if (rid > 0u && rid < bound &&
          (width == 8u || width == 16u || width == 32u || width == 64u) && sign <= 1u) {
        int_width[rid] = (uint8_t)width;
        int_signed[rid] = (uint8_t)sign;
      }
    } else if (op == SPV_OP_CONSTANT && (wc == 4u || wc == 5u)) {
      uint32_t rid = in_words[i + 2u];
      if (rid > 0u && rid < bound) {
        const_ty[rid] = in_words[i + 1u];
        const_wc[rid] = (uint8_t)wc;
        const_lo[rid] = in_words[i + 3u];
        const_hi[rid] = (wc == 5u) ? in_words[i + 4u] : 0u;
      }
    } else if (op == SPV_OP_VARIABLE && wc >= 4u) {
      uint32_t vid = in_words[i + 2u];
      if (wc != 4u && vid > 0u && vid < bound) {
        /* Reject target OpVariable with initializer (old array type mismatch). */
        var_unsafe[vid] = 1u;
      }
    }

    /* Count operand references to types/pointers (excluding annotations, names, and def IDs). */
    if (op != SPV_OP_NAME && op != 6u && op != SPV_OP_DECORATE && op != SPV_OP_MEMBER_DECORATE &&
        op != 15u && op != 16u && op != 17u && op != 10u && op != 11u && op != 14u && op != 331u) {
      uint32_t start = 1u;
      if (op == SPV_OP_TYPE_INT || op == SPV_OP_TYPE_FLOAT || op == SPV_OP_TYPE_VECTOR ||
          op == SPV_OP_TYPE_MATRIX || op == SPV_OP_TYPE_ARRAY || op == SPV_OP_TYPE_STRUCT ||
          op == SPV_OP_TYPE_POINTER || op == 19u || op == 20u || op == 25u || op == 26u ||
          op == 27u || op == 29u || op == 33u) {
        /* Type definitions: word 1 is result ID; words 2..wc-1 are operands. */
        start = 2u;
      } else if (inst_has_result_type_id(op) && wc >= 3u) {
        /* Result-producing instruction: word 1 is ResultType (a reference!), word 2 is ResultId. */
        uint32_t rty = in_words[i + 1u];
        if (rty > 0u && rty < bound && ref_cnt[rty] < UINT32_MAX) ref_cnt[rty]++;
        start = 3u;
      }
      for (uint32_t k = start; k < wc; k++) {
        uint32_t opnd = in_words[i + k];
        if (op == SPV_OP_CONSTANT && k >= 3u) break; /* Literal value words, not IDs. */
        if (op == SPV_OP_TYPE_INT || op == SPV_OP_TYPE_FLOAT) break;
        if (op == SPV_OP_TYPE_VECTOR && k == 3u) break;
        if (op == SPV_OP_TYPE_MATRIX && k == 3u) break;
        if (op == SPV_OP_TYPE_POINTER && k == 2u) continue; /* StorageClass literal. */
        if (op == SPV_OP_VARIABLE && k == 3u) continue;     /* StorageClass literal. */
        if (opnd > 0u && opnd < bound && ref_cnt[opnd] < UINT32_MAX) {
          ref_cnt[opnd]++;
        }
      }
    }

    if (in_functions) {
      /*
       * Allow ONLY OpAccessChain / OpInBoundsAccessChain with at least one index
       * (wc >= 5) so the resulting pointer points to an element, never the whole array.
       */
      bool is_safe_ac =
          (op == SPV_OP_ACCESS_CHAIN || op == SPV_OP_IN_BOUNDS_ACCESS_CHAIN) && (wc >= 5u);
      uint32_t start = (inst_has_result_type_id(op) && wc >= 3u) ? 3u : 1u;
      uint32_t end = wc;
      if (op == SPV_OP_LINE && end > 2u) end = 2u;
      else if (op == SPV_OP_LOAD && end > 4u) end = 4u;
      else if (op == SPV_OP_STORE && end > 3u) end = 3u;
      else if (op == SPV_OP_COPY_MEMORY && end > 3u) end = 3u;
      else if (op == SPV_OP_COPY_MEMORY_SIZED && end > 4u) end = 4u;
      else if ((op == SPV_OP_LIFETIME_START || op == SPV_OP_LIFETIME_STOP) && end > 2u) end = 2u;
      else if (op == 79u /* OpVectorShuffle */ && end > 5u) end = 5u;
      else if (op == 81u /* OpCompositeExtract */ && end > 4u) end = 4u;
      else if (op == 82u /* OpCompositeInsert */ && end > 5u) end = 5u;
      else if (op == 250u /* OpBranchConditional */ && end > 4u) end = 4u;
      else if (op == 246u /* OpLoopMerge */ && end > 3u) end = 3u;
      else if (op == 247u /* OpSelectionMerge */ && end > 2u) end = 2u;
      else if (op == 251u /* OpSwitch */ && end > 3u) end = 3u;

      for (uint32_t k = start; k < end; k++) {
        if (op == 12u /* OpExtInst */ && k == 4u) continue;
        if (op == SPV_OP_FUNCTION && k == 3u) continue;
        if (is_safe_ac && k == 3u) continue; /* Base operand of indexed AccessChain is safe. */
        uint32_t opnd = in_words[i + k];
        if (opnd == 0u || opnd >= bound) continue;
        var_unsafe[opnd] = 1u;
      }
    }
    i += wc;
  }

  if (!valid) {
    free(ref_cnt);
    free(const_ty);
    free(const_lo);
    free(const_hi);
    free(const_wc);
    free(int_width);
    free(int_signed);
    free(var_unsafe);
    return false;
  }

  tg_patch_t patches[KMTL_MAX_TG_MEM_SLOTS];
  uint32_t n_patches = 0u;
  uint32_t next_id = bound;
  uint64_t total_wg_bytes = (uint64_t)plan->static_wg_bytes;

  for (uint32_t v = 0u; v < plan->num_vars; v++) {
    const kido_vk_tg_var_info_t *vi = &plan->vars[v];
    if (vi->slot_index >= KMTL_MAX_TG_MEM_SLOTS || vi->var_id == 0u || vi->var_id >= bound ||
        vi->ptr_ty_id == 0u || vi->ptr_ty_id >= bound || vi->arr_ty_id == 0u ||
        vi->arr_ty_id >= bound || vi->len_const_id == 0u || vi->len_const_id >= bound ||
        vi->elem_bytes == 0u) {
      valid = false;
      break;
    }
    uint32_t req = target_bytes[vi->slot_index];
    if (req == 0u) {
      total_wg_bytes += (uint64_t)vi->orig_bytes;
      continue;
    }
    if (req < KIDO_VK_TG_SPEC_MIN_BYTES) req = KIDO_VK_TG_SPEC_MIN_BYTES;
    uint32_t new_elems = 0u, actual_bytes = 0u;
    if (!round_bytes_to_elem(req, vi->elem_bytes, &new_elems, &actual_bytes)) {
      valid = false;
      break;
    }
    total_wg_bytes += (uint64_t)actual_bytes;
    if (new_elems == vi->orig_elems) continue;

    uint32_t cty = const_ty[vi->len_const_id];
    uint32_t cwc = const_wc[vi->len_const_id];
    if (var_unsafe[vi->var_id] || cty == 0u || cty >= bound || int_width[cty] == 0u) {
      valid = false;
      break;
    }
    uint32_t orig_decoded = 0u;
    uint64_t max_int_val = 0ULL;
    if (!decode_spv_positive_int_const_u32(int_width[cty], int_signed[cty], cwc,
                                           const_lo[vi->len_const_id], const_hi[vi->len_const_id],
                                           &orig_decoded) ||
        !spv_int_max_u64(int_width[cty], int_signed[cty], &max_int_val) ||
        (uint64_t)new_elems > max_int_val) {
      valid = false;
      break;
    }

    bool exclusive = (ref_cnt[vi->arr_ty_id] == 1u && ref_cnt[vi->ptr_ty_id] == 1u);
    uint32_t need_ids = exclusive ? 1u : 3u;
    if (next_id > SPV_MAX_BOUND - need_ids) {
      valid = false;
      break;
    }

    tg_patch_t pt;
    memset(&pt, 0, sizeof(pt));
    pt.info = vi;
    pt.new_elems = new_elems;
    pt.const_ty_id = cty;
    pt.const_wc = cwc;
    pt.new_len_id = next_id++;
    pt.clone_types = !exclusive;
    if (pt.clone_types) {
      pt.new_arr_id = next_id++;
      pt.new_ptr_id = next_id++;
    }
    patches[n_patches++] = pt;
  }

  free(ref_cnt);
  free(const_ty);
  free(const_lo);
  free(const_hi);
  free(const_wc);
  free(int_width);
  free(int_signed);
  free(var_unsafe);

  if (!valid || n_patches == 0u || total_wg_bytes > (uint64_t)max_wg_bytes) {
    return false;
  }

  spv_out_t out = {0};
  if (!spv_out_append(&out, in_words, 5u)) {
    free(out.words);
    return false;
  }
  out.words[3] = next_id;

  bool emit_ok = true;
  i = 5u;
  while (i < n && emit_ok) {
    uint32_t wc = in_words[i] >> 16;
    uint32_t op = in_words[i] & 0xFFFFu;

    if (op == SPV_OP_DECORATE && wc >= 3u) {
      uint32_t tid = in_words[i + 1u];
      emit_ok = spv_out_append(&out, &in_words[i], wc);
      for (uint32_t p = 0u; p < n_patches && emit_ok; p++) {
        if (!patches[p].clone_types) continue;
        if (patches[p].info->arr_ty_id == tid) {
          emit_ok = spv_out_push(&out, in_words[i]) && spv_out_push(&out, patches[p].new_arr_id) &&
                    spv_out_append(&out, &in_words[i + 2u], wc - 2u);
        } else if (patches[p].info->ptr_ty_id == tid) {
          emit_ok = spv_out_push(&out, in_words[i]) && spv_out_push(&out, patches[p].new_ptr_id) &&
                    spv_out_append(&out, &in_words[i + 2u], wc - 2u);
        }
      }
    } else if (op == SPV_OP_CONSTANT && (wc == 4u || wc == 5u)) {
      uint32_t rid = in_words[i + 2u];
      /* Keep the original OpConstant completely intact; append fresh constants right after it. */
      emit_ok = spv_out_append(&out, &in_words[i], wc);
      for (uint32_t p = 0u; p < n_patches && emit_ok; p++) {
        if (patches[p].info->len_const_id == rid) {
          uint32_t cwc = patches[p].const_wc;
          uint32_t c_inst[5] = {
              (cwc << 16) | SPV_OP_CONSTANT,
              patches[p].const_ty_id,
              patches[p].new_len_id,
              patches[p].new_elems,
              0u,
          };
          emit_ok = spv_out_append(&out, c_inst, cwc);
        }
      }
    } else if (op == SPV_OP_TYPE_ARRAY && wc == 4u) {
      uint32_t rid = in_words[i + 1u];
      bool rewrote_inplace = false;
      for (uint32_t p = 0u; p < n_patches && emit_ok; p++) {
        if (!patches[p].clone_types && patches[p].info->arr_ty_id == rid) {
          uint32_t a_inst[4] = {
              in_words[i],
              rid,
              in_words[i + 2u],
              patches[p].new_len_id,
          };
          emit_ok = spv_out_append(&out, a_inst, 4u);
          rewrote_inplace = true;
          break;
        }
      }
      if (!rewrote_inplace && emit_ok) {
        emit_ok = spv_out_append(&out, &in_words[i], wc);
        for (uint32_t p = 0u; p < n_patches && emit_ok; p++) {
          if (patches[p].clone_types && patches[p].info->arr_ty_id == rid) {
            uint32_t a_inst[4] = {
                (4u << 16) | SPV_OP_TYPE_ARRAY,
                patches[p].new_arr_id,
                patches[p].info->elem_ty_id,
                patches[p].new_len_id,
            };
            emit_ok = spv_out_append(&out, a_inst, 4u);
          }
        }
      }
    } else if (op == SPV_OP_TYPE_POINTER && wc == 4u) {
      uint32_t rid = in_words[i + 1u];
      emit_ok = spv_out_append(&out, &in_words[i], wc);
      for (uint32_t p = 0u; p < n_patches && emit_ok; p++) {
        if (patches[p].clone_types && patches[p].info->ptr_ty_id == rid) {
          uint32_t p_inst[4] = {
              (4u << 16) | SPV_OP_TYPE_POINTER,
              patches[p].new_ptr_id,
              SPV_SC_WORKGROUP,
              patches[p].new_arr_id,
          };
          emit_ok = spv_out_append(&out, p_inst, 4u);
        }
      }
    } else if (op == SPV_OP_VARIABLE && wc == 4u) {
      uint32_t vid = in_words[i + 2u];
      uint32_t new_pty = 0u;
      for (uint32_t p = 0u; p < n_patches; p++) {
        if (patches[p].clone_types && patches[p].info->var_id == vid) {
          new_pty = patches[p].new_ptr_id;
          break;
        }
      }
      if (new_pty != 0u) {
        emit_ok = spv_out_push(&out, in_words[i]) && spv_out_push(&out, new_pty) &&
                  spv_out_append(&out, &in_words[i + 2u], wc - 2u);
      } else {
        emit_ok = spv_out_append(&out, &in_words[i], wc);
      }
    } else {
      emit_ok = spv_out_append(&out, &in_words[i], wc);
    }
    i += wc;
  }

  if (!emit_ok) {
    free(out.words);
    return false;
  }
  *out_words = out.words;
  *out_bytes = out.len * sizeof(uint32_t);
  return true;
}
