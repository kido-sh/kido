/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "vk_common_spec_const.h"
#include "vk_common_gfx_util.h"

#include <stdlib.h>
#include <string.h>

#define SPV_MAGIC 0x07230203u
#define SPV_OP_TYPE_VOID 19u
#define SPV_OP_TYPE_BOOL 20u
#define SPV_OP_TYPE_INT 21u
#define SPV_OP_TYPE_FLOAT 22u
#define SPV_OP_TYPE_VECTOR 23u
#define SPV_OP_TYPE_ARRAY 28u
#define SPV_OP_TYPE_RUNTIME_ARRAY 29u
#define SPV_OP_TYPE_STRUCT 30u
#define SPV_OP_TYPE_POINTER 32u
#define SPV_OP_CONSTANT 43u
#define SPV_OP_SPEC_CONSTANT 50u
#define SPV_OP_FUNCTION 54u
#define SPV_OP_FUNCTION_PARAMETER 55u
#define SPV_OP_FUNCTION_END 56u
#define SPV_OP_FUNCTION_CALL 57u
#define SPV_OP_VARIABLE 59u
#define SPV_OP_LOAD 61u
#define SPV_OP_STORE 62u
#define SPV_OP_ACCESS_CHAIN 65u
#define SPV_OP_IN_BOUNDS_ACCESS_CHAIN 66u
#define SPV_OP_DECORATE 71u
#define SPV_OP_MEMBER_DECORATE 72u
#define SPV_OP_VECTOR_SHUFFLE 79u
#define SPV_OP_COMPOSITE_CONSTRUCT 80u
#define SPV_OP_COMPOSITE_EXTRACT 81u
#define SPV_OP_COMPOSITE_INSERT 82u
#define SPV_OP_COPY_OBJECT 83u
#define SPV_OP_CONVERT_STOF 111u
#define SPV_OP_CONVERT_UTOF 112u
#define SPV_OP_UCONVERT 113u
#define SPV_OP_SCONVERT 114u
#define SPV_OP_BITCAST 124u
#define SPV_OP_SNI_NEG 126u
#define SPV_OP_IADD 128u
#define SPV_OP_ISUB 130u
#define SPV_OP_IMUL 132u
#define SPV_OP_UDIV 134u
#define SPV_OP_SDIV 135u
#define SPV_OP_UMOD 137u
#define SPV_OP_SREM 138u
#define SPV_OP_SMOD 139u
#define SPV_OP_LOGICAL_EQ 164u
#define SPV_OP_LOGICAL_NE 165u
#define SPV_OP_LOGICAL_OR 166u
#define SPV_OP_LOGICAL_AND 167u
#define SPV_OP_LOGICAL_NOT 168u
#define SPV_OP_SELECT 169u
#define SPV_OP_IEQUAL 170u
#define SPV_OP_INOT_EQUAL 171u
#define SPV_OP_UGT 172u
#define SPV_OP_SGT 173u
#define SPV_OP_UGE 174u
#define SPV_OP_SGE 175u
#define SPV_OP_ULT 176u
#define SPV_OP_SLT 177u
#define SPV_OP_ULE 178u
#define SPV_OP_SLE 179u
#define SPV_OP_SHIFT_R_LOG 194u
#define SPV_OP_SHIFT_R_ARITH 195u
#define SPV_OP_SHIFT_L_LOG 196u
#define SPV_OP_BITWISE_OR 197u
#define SPV_OP_BITWISE_XOR 198u
#define SPV_OP_BITWISE_AND 199u
#define SPV_OP_NOT 200u
#define SPV_OP_BITFIELD_INSERT 201u
#define SPV_OP_BITFIELD_S_EXT 202u
#define SPV_OP_BITFIELD_U_EXT 203u
#define SPV_OP_BIT_REVERSE 204u
#define SPV_OP_BIT_COUNT 205u
#define SPV_OP_PHI 245u
#define SPV_OP_LABEL 248u
#define SPV_OP_BRANCH_COND 250u
#define SPV_OP_SWITCH 251u
#define SPV_OP_RETURN_VALUE 254u

#define SPV_SC_UNIFORM 2u
#define SPV_SC_FUNCTION 7u
#define SPV_SC_STORAGE_BUFFER 12u

#define SPV_DEC_SPEC_ID 1u
#define SPV_DEC_BLOCK 2u
#define SPV_DEC_BUFFER_BLOCK 3u
#define SPV_DEC_ARRAY_STRIDE 6u
#define SPV_DEC_NON_WRITABLE 24u
#define SPV_DEC_BINDING 33u
#define SPV_DEC_DESCRIPTOR_SET 34u
#define SPV_DEC_OFFSET 35u

#define SPEC_MAX_CANDS 64u
#define SPEC_MAX_STRUCT_MEMBERS 64u

typedef struct {
  uint32_t *words;
  size_t len;
  size_t cap;
} spv_out_t;

static bool spv_out_push(spv_out_t *o, uint32_t w) {
  if (o->len == o->cap) {
    size_t ncap = o->cap ? o->cap * 2u : 512u;
    if (ncap < o->cap || ncap > KIDO_VK_MAX_SPIRV_BYTES / 4u) return false;
    uint32_t *nw = (uint32_t *)realloc(o->words, ncap * sizeof(uint32_t));
    if (!nw) return false;
    o->words = nw;
    o->cap = ncap;
  }
  o->words[o->len++] = w;
  return true;
}

static bool spv_out_append(spv_out_t *o, const uint32_t *src, size_t count) {
  for (size_t i = 0; i < count; i++) {
    if (!spv_out_push(o, src[i])) return false;
  }
  return true;
}

typedef struct {
  uint32_t struct_id;
  uint32_t num_members;
  uint32_t member_types[SPEC_MAX_STRUCT_MEMBERS];
  uint32_t member_offsets[SPEC_MAX_STRUCT_MEMBERS];
  bool member_has_offset[SPEC_MAX_STRUCT_MEMBERS];
  uint64_t member_nw_mask;
} struct_info_t;

typedef struct {
  uint32_t fn_id;
  uint32_t num_params;
  uint32_t param_ids[32];
  uint64_t ret_taint;
} fn_info_t;

typedef struct {
  uint8_t binding;
  uint16_t word_idx;
  bool is_float_use;
} cand_word_t;

typedef struct {
  uint8_t valid;
  uint8_t binding;
  uint8_t vec_len; /* 1 = scalar i32/u32, 2..4 = vector of i32/u32 */
  uint16_t byte_off;
  uint32_t pointee_ty;
} ptr_origin_t;

static struct_info_t *find_struct(struct_info_t *arr, size_t n, uint32_t id) {
  for (size_t i = 0; i < n; i++) {
    if (arr[i].struct_id == id) return &arr[i];
  }
  return NULL;
}

static fn_info_t *find_fn(fn_info_t *arr, size_t n, uint32_t id) {
  for (size_t i = 0; i < n; i++) {
    if (arr[i].fn_id == id) return &arr[i];
  }
  return NULL;
}

static int find_or_add_cand(cand_word_t *cands, uint32_t *n_cands, uint8_t binding, uint16_t word_idx) {
  for (uint32_t i = 0u; i < *n_cands; i++) {
    if (cands[i].binding == binding && cands[i].word_idx == word_idx) return (int)i;
  }
  if (*n_cands >= SPEC_MAX_CANDS) return -1;
  uint32_t idx = (*n_cands)++;
  cands[idx].binding = binding;
  cands[idx].word_idx = word_idx;
  cands[idx].is_float_use = false;
  return (int)idx;
}

static bool is_int_or_bool_op(uint32_t op) {
  switch (op) {
  case SPV_OP_COPY_OBJECT:
  case SPV_OP_UCONVERT:
  case SPV_OP_SCONVERT:
  case SPV_OP_SNI_NEG:
  case SPV_OP_IADD:
  case SPV_OP_ISUB:
  case SPV_OP_IMUL:
  case SPV_OP_UDIV:
  case SPV_OP_SDIV:
  case SPV_OP_UMOD:
  case SPV_OP_SREM:
  case SPV_OP_SMOD:
  case SPV_OP_LOGICAL_EQ:
  case SPV_OP_LOGICAL_NE:
  case SPV_OP_LOGICAL_OR:
  case SPV_OP_LOGICAL_AND:
  case SPV_OP_LOGICAL_NOT:
  case SPV_OP_SELECT:
  case SPV_OP_IEQUAL:
  case SPV_OP_INOT_EQUAL:
  case SPV_OP_UGT:
  case SPV_OP_SGT:
  case SPV_OP_UGE:
  case SPV_OP_SGE:
  case SPV_OP_ULT:
  case SPV_OP_SLT:
  case SPV_OP_ULE:
  case SPV_OP_SLE:
  case SPV_OP_SHIFT_R_LOG:
  case SPV_OP_SHIFT_R_ARITH:
  case SPV_OP_SHIFT_L_LOG:
  case SPV_OP_BITWISE_OR:
  case SPV_OP_BITWISE_XOR:
  case SPV_OP_BITWISE_AND:
  case SPV_OP_NOT:
  case SPV_OP_BITFIELD_INSERT:
  case SPV_OP_BITFIELD_S_EXT:
  case SPV_OP_BITFIELD_U_EXT:
  case SPV_OP_BIT_REVERSE:
  case SPV_OP_BIT_COUNT:
    return true;
  default:
    return false;
  }
}

bool kido_vk_spv_specialize_header_selectors(const uint32_t *in_words,
                                             size_t in_bytes,
                                             uint32_t target_set,
                                             bool force_analyze,
                                             kido_vk_header_spec_plan_t *out_plan,
                                             uint32_t **out_words,
                                             size_t *out_bytes) {
  if (!in_words || in_bytes < 20u || (in_bytes & 3u) != 0u ||
      in_bytes > KIDO_VK_MAX_SPIRV_BYTES || !out_plan || !out_words || !out_bytes) {
    return false;
  }
  memset(out_plan, 0, sizeof(*out_plan));
  *out_words = NULL;
  *out_bytes = 0u;

  size_t n = in_bytes / 4u;
  if (in_words[0] != SPV_MAGIC) return false;
  uint32_t bound = in_words[3];
  if (bound == 0u || bound > 1048576u) return false;

  /* Fast complexity pre-pass: skip small/normal shaders immediately. */
  uint32_t num_blocks = 0u;
  uint32_t num_switches = 0u;
  size_t num_structs = 0u;
  size_t num_fns = 0u;
  uint32_t max_spec_id = 0u;
  for (size_t i = 5u; i < n; ) {
    uint32_t wc = in_words[i] >> 16;
    uint32_t op = in_words[i] & 0xFFFFu;
    if (wc == 0u || wc > n - i) return false;
    if (op == SPV_OP_LABEL) num_blocks++;
    else if (op == SPV_OP_SWITCH) num_switches++;
    else if (op == SPV_OP_TYPE_STRUCT) num_structs++;
    else if (op == SPV_OP_FUNCTION) num_fns++;
    else if (op == SPV_OP_DECORATE && wc == 4u && in_words[i + 2u] == SPV_DEC_SPEC_ID) {
      if (in_words[i + 3u] > max_spec_id) max_spec_id = in_words[i + 3u];
    }
    i += wc;
  }
  if (!force_analyze && num_blocks < KIDO_VK_SPEC_MIN_BLOCKS &&
      num_switches < KIDO_VK_SPEC_MIN_SWITCHES) {
    return false;
  }

  enum {
    TY_NONE = 0,
    TY_BOOL = 1,
    TY_U32 = 2,
    TY_I32 = 3,
    TY_F32 = 4,
    TY_VEC_INT = 5,
    TY_ARRAY = 6,
    TY_STRUCT = 7,
    TY_PTR = 8,
    TY_INT_OTHER = 9,
  };

  uint8_t *ty_kind = (uint8_t *)calloc(bound, sizeof(uint8_t));
  uint32_t *ty_sub = (uint32_t *)calloc(bound, sizeof(uint32_t));
  uint32_t *ty_aux = (uint32_t *)calloc(bound, sizeof(uint32_t)); /* array stride / vec len / ptr sc */
  uint8_t *const_valid = (uint8_t *)calloc(bound, sizeof(uint8_t));
  uint32_t *const_val = (uint32_t *)calloc(bound, sizeof(uint32_t));
  uint8_t *dec_flags = (uint8_t *)calloc(bound, sizeof(uint8_t));
  uint32_t *dec_set = (uint32_t *)calloc(bound, sizeof(uint32_t));
  uint32_t *dec_binding = (uint32_t *)calloc(bound, sizeof(uint32_t));
  ptr_origin_t *ptr_orig = (ptr_origin_t *)calloc(bound, sizeof(ptr_origin_t));
  uint32_t *func_var_base = (uint32_t *)calloc(bound, sizeof(uint32_t));
  uint64_t *taint = (uint64_t *)calloc(bound, sizeof(uint64_t));
  int16_t *load_cand = (int16_t *)malloc(bound * sizeof(int16_t));
  ptr_origin_t *vec_load_orig = (ptr_origin_t *)calloc(bound, sizeof(ptr_origin_t));
  struct_info_t *structs = num_structs ? (struct_info_t *)calloc(num_structs, sizeof(*structs)) : NULL;
  fn_info_t *fns = num_fns ? (fn_info_t *)calloc(num_fns, sizeof(*fns)) : NULL;

  if (!ty_kind || !ty_sub || !ty_aux || !const_valid || !const_val || !dec_flags ||
      !dec_set || !dec_binding || !ptr_orig || !func_var_base || !taint || !load_cand ||
      !vec_load_orig || (num_structs && !structs) || (num_fns && !fns)) {
    free(ty_kind); free(ty_sub); free(ty_aux); free(const_valid); free(const_val);
    free(dec_flags); free(dec_set); free(dec_binding); free(ptr_orig);
    free(func_var_base); free(taint); free(load_cand); free(vec_load_orig);
    free(structs); free(fns);
    return false;
  }
  for (uint32_t id = 0u; id < bound; id++) load_cand[id] = -1;

  enum {
    DF_NW = 1u << 0,
    DF_BLOCK = 1u << 1,
    DF_BUF_BLOCK = 1u << 2,
    DF_HAS_SET = 1u << 3,
    DF_HAS_BINDING = 1u << 4,
  };

  size_t s_cur = 0u;
  size_t f_cur = 0u;
  fn_info_t *active_fn = NULL;
  uint32_t u32_ty_id = 0u;

  /* Pass 1: Collect types, constants, decorations, struct layouts, and function signatures. */
  for (size_t i = 5u; i < n; ) {
    uint32_t wc = in_words[i] >> 16;
    uint32_t op = in_words[i] & 0xFFFFu;

    if (op == SPV_OP_TYPE_BOOL && wc == 2u) {
      uint32_t id = in_words[i + 1u];
      if (id < bound) ty_kind[id] = TY_BOOL;
    } else if (op == SPV_OP_TYPE_INT && wc == 4u) {
      uint32_t id = in_words[i + 1u];
      uint32_t width = in_words[i + 2u];
      uint32_t signedness = in_words[i + 3u];
      if (id < bound) {
        if (width == 32u && signedness == 0u) {
          ty_kind[id] = TY_U32;
          if (u32_ty_id == 0u) u32_ty_id = id;
        } else if (width == 32u && signedness == 1u) {
          ty_kind[id] = TY_I32;
        } else {
          ty_kind[id] = TY_INT_OTHER;
        }
      }
    } else if (op == SPV_OP_TYPE_FLOAT && wc == 3u) {
      uint32_t id = in_words[i + 1u];
      if (id < bound && in_words[i + 2u] == 32u) ty_kind[id] = TY_F32;
    } else if (op == SPV_OP_TYPE_VECTOR && wc == 4u) {
      uint32_t id = in_words[i + 1u];
      uint32_t comp = in_words[i + 2u];
      uint32_t cnt = in_words[i + 3u];
      if (id < bound && comp < bound &&
          (ty_kind[comp] == TY_U32 || ty_kind[comp] == TY_I32) &&
          cnt >= 2u && cnt <= 4u) {
        ty_kind[id] = TY_VEC_INT;
        ty_sub[id] = comp;
        ty_aux[id] = cnt;
      }
    } else if ((op == SPV_OP_TYPE_ARRAY || op == SPV_OP_TYPE_RUNTIME_ARRAY) && wc >= 3u) {
      uint32_t id = in_words[i + 1u];
      if (id < bound) {
        ty_kind[id] = TY_ARRAY;
        ty_sub[id] = in_words[i + 2u];
      }
    } else if (op == SPV_OP_TYPE_STRUCT && wc >= 2u) {
      uint32_t id = in_words[i + 1u];
      if (id < bound && s_cur < num_structs) {
        ty_kind[id] = TY_STRUCT;
        struct_info_t *st = &structs[s_cur++];
        st->struct_id = id;
        uint32_t nm = wc - 2u;
        st->num_members = (nm <= SPEC_MAX_STRUCT_MEMBERS) ? nm : SPEC_MAX_STRUCT_MEMBERS;
        for (uint32_t m = 0u; m < st->num_members; m++) {
          st->member_types[m] = in_words[i + 2u + m];
        }
      }
    } else if (op == SPV_OP_TYPE_POINTER && wc == 4u) {
      uint32_t id = in_words[i + 1u];
      if (id < bound) {
        ty_kind[id] = TY_PTR;
        ty_aux[id] = in_words[i + 2u]; /* storage class */
        ty_sub[id] = in_words[i + 3u]; /* pointee type */
      }
    } else if (op == SPV_OP_CONSTANT && wc == 4u) {
      uint32_t rty = in_words[i + 1u];
      uint32_t rid = in_words[i + 2u];
      if (rid < bound && rty < bound &&
          (ty_kind[rty] == TY_U32 || ty_kind[rty] == TY_I32 || ty_kind[rty] == TY_INT_OTHER)) {
        const_valid[rid] = 1u;
        const_val[rid] = in_words[i + 3u];
      }
    } else if (op == SPV_OP_DECORATE && wc >= 3u) {
      uint32_t tid = in_words[i + 1u];
      uint32_t dec = in_words[i + 2u];
      if (tid < bound) {
        if (dec == SPV_DEC_NON_WRITABLE) dec_flags[tid] |= DF_NW;
        else if (dec == SPV_DEC_BLOCK) dec_flags[tid] |= DF_BLOCK;
        else if (dec == SPV_DEC_BUFFER_BLOCK) dec_flags[tid] |= DF_BUF_BLOCK;
        else if (dec == SPV_DEC_ARRAY_STRIDE && wc == 4u) ty_aux[tid] = in_words[i + 3u];
        else if (dec == SPV_DEC_DESCRIPTOR_SET && wc == 4u) {
          dec_flags[tid] |= DF_HAS_SET;
          dec_set[tid] = in_words[i + 3u];
        } else if (dec == SPV_DEC_BINDING && wc == 4u) {
          dec_flags[tid] |= DF_HAS_BINDING;
          dec_binding[tid] = in_words[i + 3u];
        }
      }
    } else if (op == SPV_OP_FUNCTION && wc == 5u) {
      if (f_cur < num_fns) {
        active_fn = &fns[f_cur++];
        active_fn->fn_id = in_words[i + 2u];
      } else {
        active_fn = NULL;
      }
    } else if (op == SPV_OP_FUNCTION_PARAMETER && wc == 3u) {
      if (active_fn && active_fn->num_params < 32u) {
        active_fn->param_ids[active_fn->num_params++] = in_words[i + 2u];
      }
    } else if (op == SPV_OP_FUNCTION_END) {
      active_fn = NULL;
    }
    i += wc;
  }

  /* Pass 1b: Apply MemberDecorate (may appear before OpTypeStruct in SPIR-V logical layout!). */
  for (size_t i = 5u; i < n; ) {
    uint32_t wc = in_words[i] >> 16;
    uint32_t op = in_words[i] & 0xFFFFu;
    if (op == SPV_OP_MEMBER_DECORATE && wc >= 4u) {
      uint32_t sid = in_words[i + 1u];
      uint32_t midx = in_words[i + 2u];
      uint32_t dec = in_words[i + 3u];
      struct_info_t *st = find_struct(structs, s_cur, sid);
      if (st && midx < SPEC_MAX_STRUCT_MEMBERS) {
        if (dec == SPV_DEC_OFFSET && wc == 5u) {
          st->member_offsets[midx] = in_words[i + 4u];
          st->member_has_offset[midx] = true;
        } else if (dec == SPV_DEC_NON_WRITABLE) {
          st->member_nw_mask |= (1ULL << midx);
        }
      }
    }
    i += wc;
  }

  /* Must have a u32 type to emit OpSpecConstant %u32. */
  if (u32_ty_id == 0u) goto fail_cleanup;

  /* Pass 2: Seed NonWritable buffer interface OpVariables on target_set, and trace constant-offset
     AccessChains and Loads into candidate slots. */
  cand_word_t cands[SPEC_MAX_CANDS];
  uint32_t n_cands = 0u;

  for (size_t i = 5u; i < n; ) {
    uint32_t wc = in_words[i] >> 16;
    uint32_t op = in_words[i] & 0xFFFFu;

    if (op == SPV_OP_VARIABLE && wc >= 4u) {
      uint32_t pty = in_words[i + 1u];
      uint32_t vid = in_words[i + 2u];
      uint32_t sc = in_words[i + 3u];
      if (vid < bound && pty < bound && ty_kind[pty] == TY_PTR) {
        uint32_t inner = ty_sub[pty];
        if (sc == SPV_SC_FUNCTION) {
          bool is_int_local = false;
          if (inner < bound) {
            uint8_t ik = ty_kind[inner];
            if (ik == TY_U32 || ik == TY_I32 || ik == TY_BOOL || ik == TY_VEC_INT) {
              is_int_local = true;
            } else if (ik == TY_ARRAY && ty_sub[inner] < bound) {
              uint8_t ek = ty_kind[ty_sub[inner]];
              if (ek == TY_U32 || ek == TY_I32 || ek == TY_BOOL || ek == TY_VEC_INT) {
                is_int_local = true;
              }
            }
          }
          if (is_int_local) func_var_base[vid] = vid;
        } else if (sc == SPV_SC_STORAGE_BUFFER || sc == SPV_SC_UNIFORM) {
          uint32_t set = (dec_flags[vid] & DF_HAS_SET) ? dec_set[vid] : 0u;
          if ((dec_flags[vid] & DF_HAS_BINDING) && set == target_set &&
              dec_binding[vid] < KMTL_MAX_BUFFER_SLOTS && inner < bound && ty_kind[inner] == TY_STRUCT) {
            struct_info_t *st = find_struct(structs, s_cur, inner);
            bool all_members_nw = false;
            if (st && st->num_members > 0u && st->num_members <= 64u) {
              uint64_t all_bits = (st->num_members == 64u) ? ~0ULL : ((1ULL << st->num_members) - 1ULL);
              all_members_nw = ((st->member_nw_mask & all_bits) == all_bits);
            }
            bool is_ubo = (sc == SPV_SC_UNIFORM && (dec_flags[inner] & DF_BUF_BLOCK) == 0u);
            bool is_nw = is_ubo || ((dec_flags[vid] & DF_NW) != 0u) ||
                         ((dec_flags[inner] & DF_NW) != 0u) || all_members_nw;
            if (is_nw) {
              ptr_orig[vid] = (ptr_origin_t){
                  .valid = 1u,
                  .binding = (uint8_t)dec_binding[vid],
                  .vec_len = 0u,
                  .byte_off = 0u,
                  .pointee_ty = inner,
              };
            }
          }
        }
      }
    } else if ((op == SPV_OP_ACCESS_CHAIN || op == SPV_OP_IN_BOUNDS_ACCESS_CHAIN) && wc >= 4u) {
      uint32_t rid = in_words[i + 2u];
      uint32_t base = in_words[i + 3u];
      if (rid < bound && base < bound && func_var_base[base] != 0u) {
        func_var_base[rid] = func_var_base[base];
      } else if (rid < bound && base < bound && ptr_orig[base].valid) {
        uint32_t cur_ty = ptr_orig[base].pointee_ty;
        uint32_t cur_off = ptr_orig[base].byte_off;
        bool chain_ok = true;
        for (uint32_t a = 4u; a < wc && chain_ok; a++) {
          uint32_t idx_id = in_words[i + a];
          if (idx_id >= bound || !const_valid[idx_id]) {
            chain_ok = false;
            break;
          }
          uint32_t k = const_val[idx_id];
          if (cur_ty >= bound) { chain_ok = false; break; }
          if (ty_kind[cur_ty] == TY_STRUCT) {
            struct_info_t *st = find_struct(structs, s_cur, cur_ty);
            if (!st || k >= st->num_members || !st->member_has_offset[k]) {
              chain_ok = false;
              break;
            }
            uint32_t moff = st->member_offsets[k];
            if (moff > KIDO_VK_SPEC_MAX_HEADER_BYTES || cur_off > KIDO_VK_SPEC_MAX_HEADER_BYTES - moff) {
              chain_ok = false;
              break;
            }
            cur_off += moff;
            cur_ty = st->member_types[k];
          } else if (ty_kind[cur_ty] == TY_ARRAY) {
            uint32_t stride = ty_aux[cur_ty];
            if (stride == 0u || k > KIDO_VK_SPEC_MAX_HEADER_BYTES / stride) {
              chain_ok = false;
              break;
            }
            uint32_t delta = k * stride;
            if (cur_off > KIDO_VK_SPEC_MAX_HEADER_BYTES - delta) {
              chain_ok = false;
              break;
            }
            cur_off += delta;
            cur_ty = ty_sub[cur_ty];
          } else if (ty_kind[cur_ty] == TY_VEC_INT) {
            if (k >= ty_aux[cur_ty] || cur_off > KIDO_VK_SPEC_MAX_HEADER_BYTES - k * 4u) {
              chain_ok = false;
              break;
            }
            cur_off += k * 4u;
            cur_ty = ty_sub[cur_ty];
          } else {
            chain_ok = false;
          }
        }
        if (chain_ok && cur_ty < bound) {
          uint8_t vlen = 0u;
          if (ty_kind[cur_ty] == TY_U32 || ty_kind[cur_ty] == TY_I32) {
            vlen = 1u;
          } else if (ty_kind[cur_ty] == TY_VEC_INT) {
            vlen = (uint8_t)ty_aux[cur_ty];
          }
          ptr_orig[rid] = (ptr_origin_t){
              .valid = 1u,
              .binding = ptr_orig[base].binding,
              .vec_len = vlen,
              .byte_off = (uint16_t)cur_off,
              .pointee_ty = cur_ty,
          };
        }
      }
    } else if (op == SPV_OP_COPY_OBJECT && wc == 4u) {
      uint32_t rid = in_words[i + 2u];
      uint32_t src = in_words[i + 3u];
      if (rid < bound && src < bound) {
        if (ptr_orig[src].valid) ptr_orig[rid] = ptr_orig[src];
        if (func_var_base[src] != 0u) func_var_base[rid] = func_var_base[src];
      }
    } else if (op == SPV_OP_LOAD && wc >= 4u) {
      uint32_t rty = in_words[i + 1u];
      uint32_t rid = in_words[i + 2u];
      uint32_t ptr = in_words[i + 3u];
      if (rid < bound && rty < bound && ptr < bound && ptr_orig[ptr].valid) {
        if (ptr_orig[ptr].vec_len == 1u && (ty_kind[rty] == TY_U32 || ty_kind[rty] == TY_I32) &&
            (ptr_orig[ptr].byte_off & 3u) == 0u &&
            ptr_orig[ptr].byte_off + 4u <= KIDO_VK_SPEC_MAX_HEADER_BYTES) {
          uint16_t widx = (uint16_t)(ptr_orig[ptr].byte_off / 4u);
          int ci = find_or_add_cand(cands, &n_cands, ptr_orig[ptr].binding, widx);
          if (ci >= 0) {
            load_cand[rid] = (int16_t)ci;
            taint[rid] |= (1ULL << (uint32_t)ci);
          }
        } else if (ptr_orig[ptr].vec_len >= 2u && ty_kind[rty] == TY_VEC_INT &&
                   (ptr_orig[ptr].byte_off & 3u) == 0u) {
          vec_load_orig[rid] = ptr_orig[ptr];
        }
      }
    } else if (op == SPV_OP_COMPOSITE_EXTRACT && wc == 5u) {
      uint32_t rty = in_words[i + 1u];
      uint32_t rid = in_words[i + 2u];
      uint32_t comp = in_words[i + 3u];
      uint32_t elem = in_words[i + 4u];
      if (rid < bound && rty < bound && comp < bound && vec_load_orig[comp].valid &&
          elem < vec_load_orig[comp].vec_len &&
          (ty_kind[rty] == TY_U32 || ty_kind[rty] == TY_I32)) {
        uint32_t boff = (uint32_t)vec_load_orig[comp].byte_off + elem * 4u;
        if (boff + 4u <= KIDO_VK_SPEC_MAX_HEADER_BYTES) {
          int ci = find_or_add_cand(cands, &n_cands, vec_load_orig[comp].binding, (uint16_t)(boff / 4u));
          if (ci >= 0) {
            load_cand[rid] = (int16_t)ci;
            taint[rid] |= (1ULL << (uint32_t)ci);
          }
        }
      }
    }
    i += wc;
  }

  if (n_cands == 0u) goto fail_cleanup;

  /* Pass 3: Bounded fixed-point forward taint propagation through pure integer/bit/bool ops,
     composite/array aggregates, function-local integer variables, OpPhi, and OpFunctionCall.
     Also flag direct float reuses. */
  for (uint32_t iter = 0u; iter < 10u; iter++) {
    bool changed = false;
    fn_info_t *cur_fn = NULL;
    for (size_t i = 5u; i < n; ) {
      uint32_t wc = in_words[i] >> 16;
      uint32_t op = in_words[i] & 0xFFFFu;

      if (op == SPV_OP_FUNCTION && wc == 5u) {
        cur_fn = find_fn(fns, f_cur, in_words[i + 2u]);
      } else if (op == SPV_OP_FUNCTION_END) {
        cur_fn = NULL;
      } else if (op == SPV_OP_BITCAST && wc == 4u) {
        uint32_t rty = in_words[i + 1u];
        uint32_t rid = in_words[i + 2u];
        uint32_t src = in_words[i + 3u];
        if (rid < bound && rty < bound && src < bound) {
          if (ty_kind[rty] == TY_F32) {
            /* Direct bitcast of a loaded candidate word to float32 -> continuous float uniform. */
            if (load_cand[src] >= 0) cands[load_cand[src]].is_float_use = true;
          } else if (ty_kind[rty] == TY_U32 || ty_kind[rty] == TY_I32) {
            uint64_t nt = taint[rid] | taint[src];
            if (nt != taint[rid]) { taint[rid] = nt; changed = true; }
          }
        }
      } else if ((op == SPV_OP_CONVERT_STOF || op == SPV_OP_CONVERT_UTOF) && wc == 4u) {
        uint32_t src = in_words[i + 3u];
        if (src < bound && load_cand[src] >= 0) {
          cands[load_cand[src]].is_float_use = true;
        }
      } else if (op == SPV_OP_COMPOSITE_CONSTRUCT && wc >= 4u) {
        uint32_t rty = in_words[i + 1u];
        uint32_t rid = in_words[i + 2u];
        if (rid < bound && rty < bound &&
            (ty_kind[rty] == TY_VEC_INT ||
             (ty_kind[rty] == TY_ARRAY && ty_sub[rty] < bound &&
              (ty_kind[ty_sub[rty]] == TY_U32 || ty_kind[ty_sub[rty]] == TY_I32 ||
               ty_kind[ty_sub[rty]] == TY_BOOL || ty_kind[ty_sub[rty]] == TY_VEC_INT)))) {
          uint64_t acc = taint[rid];
          for (uint32_t a = 3u; a < wc; a++) {
            uint32_t oid = in_words[i + a];
            if (oid < bound) acc |= taint[oid];
          }
          if (acc != taint[rid]) { taint[rid] = acc; changed = true; }
        }
      } else if (op == SPV_OP_COMPOSITE_EXTRACT && wc >= 5u) {
        uint32_t rty = in_words[i + 1u];
        uint32_t rid = in_words[i + 2u];
        uint32_t comp = in_words[i + 3u];
        if (rid < bound && rty < bound && comp < bound &&
            (ty_kind[rty] == TY_U32 || ty_kind[rty] == TY_I32 || ty_kind[rty] == TY_BOOL ||
             ty_kind[rty] == TY_VEC_INT)) {
          uint64_t nt = taint[rid] | taint[comp];
          if (nt != taint[rid]) { taint[rid] = nt; changed = true; }
        }
      } else if (op == SPV_OP_COMPOSITE_INSERT && wc >= 6u) {
        uint32_t rty = in_words[i + 1u];
        uint32_t rid = in_words[i + 2u];
        uint32_t obj = in_words[i + 3u];
        uint32_t comp = in_words[i + 4u];
        if (rid < bound && rty < bound && obj < bound && comp < bound &&
            (ty_kind[rty] == TY_VEC_INT || ty_kind[rty] == TY_ARRAY)) {
          uint64_t nt = taint[rid] | taint[obj] | taint[comp];
          if (nt != taint[rid]) { taint[rid] = nt; changed = true; }
        }
      } else if (op == SPV_OP_VECTOR_SHUFFLE && wc >= 6u) {
        uint32_t rty = in_words[i + 1u];
        uint32_t rid = in_words[i + 2u];
        uint32_t v1 = in_words[i + 3u];
        uint32_t v2 = in_words[i + 4u];
        if (rid < bound && rty < bound && v1 < bound && v2 < bound &&
            ty_kind[rty] == TY_VEC_INT) {
          uint64_t nt = taint[rid] | taint[v1] | taint[v2];
          if (nt != taint[rid]) { taint[rid] = nt; changed = true; }
        }
      } else if ((op == SPV_OP_ACCESS_CHAIN || op == SPV_OP_IN_BOUNDS_ACCESS_CHAIN) && wc >= 4u) {
        uint32_t rid = in_words[i + 2u];
        uint32_t base = in_words[i + 3u];
        if (rid < bound && base < bound && func_var_base[base] != 0u &&
            func_var_base[rid] != func_var_base[base]) {
          func_var_base[rid] = func_var_base[base];
          changed = true;
        }
      } else if (is_int_or_bool_op(op) && wc >= 4u) {
        uint32_t rty = in_words[i + 1u];
        uint32_t rid = in_words[i + 2u];
        if (rid < bound && rty < bound &&
            (ty_kind[rty] == TY_U32 || ty_kind[rty] == TY_I32 || ty_kind[rty] == TY_BOOL ||
             ty_kind[rty] == TY_INT_OTHER)) {
          uint64_t acc = taint[rid];
          for (uint32_t a = 3u; a < wc; a++) {
            uint32_t oid = in_words[i + a];
            if (oid < bound) acc |= taint[oid];
          }
          if (acc != taint[rid]) { taint[rid] = acc; changed = true; }
        }
      } else if (op == SPV_OP_PHI && wc >= 5u) {
        uint32_t rty = in_words[i + 1u];
        uint32_t rid = in_words[i + 2u];
        if (rid < bound && rty < bound &&
            (ty_kind[rty] == TY_U32 || ty_kind[rty] == TY_I32 || ty_kind[rty] == TY_BOOL)) {
          uint64_t acc = taint[rid];
          for (uint32_t a = 3u; a + 1u < wc; a += 2u) {
            uint32_t vid = in_words[i + a];
            if (vid < bound) acc |= taint[vid];
          }
          if (acc != taint[rid]) { taint[rid] = acc; changed = true; }
        }
      } else if (op == SPV_OP_STORE && wc >= 3u) {
        uint32_t ptr = in_words[i + 1u];
        uint32_t val = in_words[i + 2u];
        if (ptr < bound && val < bound && func_var_base[ptr] != 0u) {
          uint32_t b = func_var_base[ptr];
          uint64_t nt = taint[b] | taint[val];
          if (nt != taint[b]) { taint[b] = nt; changed = true; }
        }
      } else if (op == SPV_OP_LOAD && wc >= 4u) {
        uint32_t rid = in_words[i + 2u];
        uint32_t ptr = in_words[i + 3u];
        if (rid < bound && ptr < bound && func_var_base[ptr] != 0u) {
          uint32_t b = func_var_base[ptr];
          uint64_t nt = taint[rid] | taint[b];
          if (nt != taint[rid]) { taint[rid] = nt; changed = true; }
        }
      } else if (op == SPV_OP_FUNCTION_CALL && wc >= 4u) {
        uint32_t rty = in_words[i + 1u];
        uint32_t rid = in_words[i + 2u];
        fn_info_t *callee = find_fn(fns, f_cur, in_words[i + 3u]);
        if (callee) {
          uint32_t nargs = wc - 4u;
          for (uint32_t p = 0u; p < nargs && p < callee->num_params; p++) {
            uint32_t arg = in_words[i + 4u + p];
            uint32_t pid = callee->param_ids[p];
            if (arg < bound && pid < bound) {
              uint64_t nt = taint[pid] | taint[arg];
              if (nt != taint[pid]) { taint[pid] = nt; changed = true; }
              if (func_var_base[arg] != 0u && func_var_base[pid] == 0u) {
                func_var_base[pid] = func_var_base[arg];
                changed = true;
              }
            }
          }
          if (rid < bound && rty < bound &&
              (ty_kind[rty] == TY_U32 || ty_kind[rty] == TY_I32 || ty_kind[rty] == TY_BOOL)) {
            uint64_t nt = taint[rid] | callee->ret_taint;
            if (nt != taint[rid]) { taint[rid] = nt; changed = true; }
          }
        }
      } else if (op == SPV_OP_RETURN_VALUE && wc == 2u && cur_fn) {
        uint32_t rv = in_words[i + 1u];
        if (rv < bound) {
          uint64_t nt = cur_fn->ret_taint | taint[rv];
          if (nt != cur_fn->ret_taint) { cur_fn->ret_taint = nt; changed = true; }
        }
      }
      i += wc;
    }
    if (!changed) break;
  }

  /* Collect all candidate words that actually drive discrete control flow (OpSwitch / OpBranchConditional). */
  uint64_t switch_mask = 0ULL;
  uint64_t branch_mask = 0ULL;
  for (size_t i = 5u; i < n; ) {
    uint32_t wc = in_words[i] >> 16;
    uint32_t op = in_words[i] & 0xFFFFu;
    if (op == SPV_OP_SWITCH && wc >= 3u) {
      uint32_t sel = in_words[i + 1u];
      if (sel < bound) switch_mask |= taint[sel];
    } else if (op == SPV_OP_BRANCH_COND && wc >= 4u) {
      uint32_t cond = in_words[i + 1u];
      if (cond < bound) branch_mask |= taint[cond];
    }
    i += wc;
  }

  uint64_t sel_mask = switch_mask | branch_mask;
  /* Exclude pure float words unless they explicitly feed an integer OpSwitch. */
  for (uint32_t c = 0u; c < n_cands; c++) {
    if (cands[c].is_float_use && ((switch_mask & (1ULL << c)) == 0ULL)) {
      sel_mask &= ~(1ULL << c);
    }
  }
  if (sel_mask == 0ULL) goto fail_cleanup;

  /* Build sorted plan capped at KIDO_VK_SPEC_MAX_WORDS. */
  uint32_t cand_to_entry[SPEC_MAX_CANDS];
  for (uint32_t c = 0u; c < SPEC_MAX_CANDS; c++) cand_to_entry[c] = UINT32_MAX;

  uint32_t sel_cands[SPEC_MAX_CANDS];
  uint32_t n_sel = 0u;
  for (uint32_t c = 0u; c < n_cands; c++) {
    if (sel_mask & (1ULL << c)) sel_cands[n_sel++] = c;
  }
  /* Sort deterministically by (binding, word_idx). */
  for (uint32_t a = 1u; a < n_sel; a++) {
    uint32_t key = sel_cands[a];
    uint32_t j = a;
    while (j > 0u) {
      uint32_t prev = sel_cands[j - 1u];
      if (cands[prev].binding < cands[key].binding ||
          (cands[prev].binding == cands[key].binding && cands[prev].word_idx <= cands[key].word_idx)) {
        break;
      }
      sel_cands[j] = prev;
      j--;
    }
    sel_cands[j] = key;
  }
  if (n_sel > KIDO_VK_SPEC_MAX_WORDS) n_sel = KIDO_VK_SPEC_MAX_WORDS;

  uint32_t base_spec_id = (max_spec_id >= 2000u) ? (max_spec_id + 1u) : 2000u;
  uint32_t next_id = bound;
  uint32_t entry_const_id[KIDO_VK_SPEC_MAX_WORDS];

  kido_vk_header_spec_plan_t plan;
  memset(&plan, 0, sizeof(plan));
  plan.num_entries = n_sel;
  for (uint32_t e = 0u; e < n_sel; e++) {
    uint32_t c = sel_cands[e];
    uint8_t b = cands[c].binding;
    uint16_t wi = cands[c].word_idx;
    plan.entries[e] = (kido_vk_header_spec_entry_t){
        .binding = b,
        .word_idx = wi,
        .spec_id = base_spec_id + e,
    };
    plan.binding_mask |= (1u << b);
    uint32_t need_b = ((uint32_t)wi + 1u) * 4u;
    if (need_b > plan.min_bytes_by_binding[b]) plan.min_bytes_by_binding[b] = need_b;
    cand_to_entry[c] = e;
    entry_const_id[e] = next_id++;
  }

  /* Pass 4: Emit rewritten SPIR-V with OpDecorate SpecId, OpSpecConstant %u32, and
     OpCopyObject / OpBitcast replacements for every specialized header load. */
  spv_out_t out = {0};
  out.cap = n + (size_t)n_sel * 8u + 32u;
  out.words = (uint32_t *)malloc(out.cap * sizeof(uint32_t));
  if (!out.words) goto fail_cleanup;

  bool ok = spv_out_append(&out, in_words, 5u);
  bool emitted_decs = false;
  bool emitted_consts = false;
  uint32_t rewrites = 0u;

  for (size_t i = 5u; i < n && ok; ) {
    uint32_t wc = in_words[i] >> 16;
    uint32_t op = in_words[i] & 0xFFFFu;

    /* Insert OpDecorate SpecId right before the Types/Constants/Globals section. */
    if (!emitted_decs &&
        ((op >= 19u && op <= 39u) || (op >= 41u && op <= 52u) || op == SPV_OP_VARIABLE ||
         op == SPV_OP_FUNCTION)) {
      for (uint32_t e = 0u; e < n_sel && ok; e++) {
        uint32_t dec_inst[4] = {
            (4u << 16) | SPV_OP_DECORATE,
            entry_const_id[e],
            SPV_DEC_SPEC_ID,
            plan.entries[e].spec_id,
        };
        ok = spv_out_append(&out, dec_inst, 4u);
      }
      emitted_decs = true;
    }

    /* Insert OpSpecConstant %u32 right before the first OpFunction. */
    if (!emitted_consts && op == SPV_OP_FUNCTION) {
      for (uint32_t e = 0u; e < n_sel && ok; e++) {
        uint32_t sc_inst[4] = {
            (4u << 16) | SPV_OP_SPEC_CONSTANT,
            u32_ty_id,
            entry_const_id[e],
            0u,
        };
        ok = spv_out_append(&out, sc_inst, 4u);
      }
      emitted_consts = true;
    }

    if ((op == SPV_OP_LOAD && wc >= 4u) || (op == SPV_OP_COMPOSITE_EXTRACT && wc == 5u)) {
      uint32_t rty = in_words[i + 1u];
      uint32_t rid = in_words[i + 2u];
      if (rid < bound && rty < bound && load_cand[rid] >= 0 &&
          cand_to_entry[load_cand[rid]] != UINT32_MAX) {
        uint32_t e = cand_to_entry[load_cand[rid]];
        uint32_t rep_op = (rty == u32_ty_id) ? SPV_OP_COPY_OBJECT : SPV_OP_BITCAST;
        uint32_t rep[4] = {
            (4u << 16) | rep_op,
            rty,
            rid,
            entry_const_id[e],
        };
        ok = spv_out_append(&out, rep, 4u);
        rewrites++;
        i += wc;
        continue;
      }
    }

    ok = spv_out_append(&out, &in_words[i], wc);
    i += wc;
  }

  free(ty_kind); free(ty_sub); free(ty_aux); free(const_valid); free(const_val);
  free(dec_flags); free(dec_set); free(dec_binding); free(ptr_orig);
  free(func_var_base); free(taint); free(load_cand); free(vec_load_orig);
  free(structs); free(fns);

  if (!ok || !emitted_decs || !emitted_consts || rewrites == 0u || next_id > 1048576u) {
    free(out.words);
    return false;
  }
  out.words[3] = next_id;
  *out_plan = plan;
  *out_words = out.words;
  *out_bytes = out.len * sizeof(uint32_t);
  return true;

fail_cleanup:
  free(ty_kind); free(ty_sub); free(ty_aux); free(const_valid); free(const_val);
  free(dec_flags); free(dec_set); free(dec_binding); free(ptr_orig);
  free(func_var_base); free(taint); free(load_cand); free(vec_load_orig);
  free(structs); free(fns);
  return false;
}
