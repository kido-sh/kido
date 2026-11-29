/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "air2_bridge.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KIDO_SPIRV_MAGIC 0x07230203u

static void set_err(char *err_buf, size_t err_cap, const char *msg) {
  if (err_buf && err_cap > 0) {
    snprintf(err_buf, err_cap, "%s", msg ? msg : "air2 error");
  }
}

static uint32_t sanitize_pow2_align(uint32_t v) {
  if (v <= 1u) return v;
  if ((v & (v - 1u)) == 0u) return v;
  /* Round down to the largest power of two not exceeding v. */
  uint32_t p = 1u;
  while (p <= (v >> 1)) {
    p <<= 1;
  }
  return p;
}

void kido_air2_eval_coop_matrix_modes(const kido_air2_coop_mode_t *modes,
                                      size_t count,
                                      bool has_fp16_storage,
                                      bool *out_fp16_8x8,
                                      bool *out_fp32_8x8) {
  bool fp16_f16 = false;
  bool fp16_f32 = false;
  bool fp32_f32 = false;

  if (modes) {
    for (size_t i = 0; i < count; i++) {
      const kido_air2_coop_mode_t *m = &modes[i];
      if (!m->all_float || !m->is_subgroup_scope || m->saturating_accum) continue;
      if (m->m_size != 8u || m->n_size != 8u || m->k_size != 8u) continue;
      if (m->a_bits == 16u && m->b_bits == 16u && m->c_bits == 16u && m->result_bits == 16u) {
        fp16_f16 = true;
      } else if (m->a_bits == 16u && m->b_bits == 16u && m->c_bits == 32u && m->result_bits == 32u) {
        fp16_f32 = true;
      } else if (m->a_bits == 32u && m->b_bits == 32u && m->c_bits == 32u && m->result_bits == 32u) {
        fp32_f32 = true;
      }
    }
  }

  if (out_fp16_8x8) *out_fp16_8x8 = has_fp16_storage && fp16_f16 && fp16_f32;
  if (out_fp32_8x8) *out_fp32_8x8 = fp32_f32;
}

bool kido_air2_build_caps(const kido_air2_hw_info_t *hw, air2_target_caps_t *out_caps) {
  if (!hw || !out_caps) return false;
  if (air2_abi_version() != AIR2_ABI_VERSION) return false;

  if (air2_caps_init_preset(out_caps, AIR2_PROFILE_VULKAN_GENERIC) != AIR2_OK) {
    return false;
  }

  out_caps->local_size_spec_id_base = KIDO_AIR2_LOCAL_SIZE_SPEC_ID_BASE;
  out_caps->has_float16 = hw->has_float16;
  out_caps->has_bfloat16 = hw->has_bfloat16;
  out_caps->has_int16 = hw->has_int16;
  out_caps->has_int8 = hw->has_int8;
  out_caps->has_storage_16bit = hw->has_storage_16bit;
  out_caps->has_storage_8bit = hw->has_storage_8bit;
  out_caps->has_int64 = hw->has_int64;
  out_caps->has_coop_matrix_fp16_8x8 =
      hw->has_coop_matrix_fp16_8x8 && hw->has_float16 && hw->has_storage_16bit;
  out_caps->has_coop_matrix_fp32_8x8 = hw->has_coop_matrix_fp32_8x8;
  if (hw->max_workgroup_memory > 0u) {
    out_caps->max_workgroup_memory = hw->max_workgroup_memory;
  }
  out_caps->subgroup_ops = hw->subgroup_ops;
  out_caps->subgroup_size = hw->subgroup_size ? hw->subgroup_size : 16u;
  out_caps->ssbo_offset_align = sanitize_pow2_align(hw->ssbo_offset_align);
  return true;
}

uint32_t kido_air2_fn_type_to_mtl(uint8_t air2_fn_type) {
  switch (air2_fn_type) {
  case AIR2_FN_VERTEX:
    return 1u; /* MTLFunctionTypeVertex */
  case AIR2_FN_FRAGMENT:
    return 2u; /* MTLFunctionTypeFragment */
  case AIR2_FN_COMPUTE:
    return 3u; /* MTLFunctionTypeKernel */
  default:
    return 0u;
  }
}

size_t kido_air2_encode_all_names(const air2_metallib_index_t *idx,
                                  bool include_graphics,
                                  char *out_buf,
                                  size_t out_cap) {
  if (!idx) return 0;
  if (out_buf && out_cap == 0) return 0;

  size_t pos = 0;
  for (size_t i = 0; i < idx->count; i++) {
    uint8_t ft = idx->funcs[i].fn_type;
    if (include_graphics) {
      if (ft != AIR2_FN_COMPUTE && ft != AIR2_FN_VERTEX && ft != AIR2_FN_FRAGMENT) continue;
    } else {
      if (ft != AIR2_FN_COMPUTE) continue;
    }
    const char *name = idx->funcs[i].name;
    if (!name) continue;
    size_t nlen = strlen(name);
    if (nlen == 0) continue;
    if (out_buf) {
      if (nlen + 1u > out_cap - pos) break;
      memcpy(out_buf + pos, name, nlen + 1u);
    }
    pos += nlen + 1u;
  }
  return pos;
}

size_t kido_air2_encode_compute_names(const air2_metallib_index_t *idx,
                                      char *out_buf,
                                      size_t out_cap) {
  return kido_air2_encode_all_names(idx, false, out_buf, out_cap);
}

bool kido_air2_inspect_metallib_names_ex(const uint8_t *mlib,
                                         size_t mlib_len,
                                         bool include_graphics,
                                         char **out_names,
                                         size_t *out_names_len,
                                         size_t max_names_bytes,
                                         char *err_buf,
                                         size_t err_cap) {
  if (out_names) *out_names = NULL;
  if (out_names_len) *out_names_len = 0;
  if (err_buf && err_cap > 0) err_buf[0] = '\0';

  if (!mlib || mlib_len == 0 || mlib_len > KIDO_METALLIB_MAX_BYTES || !out_names || !out_names_len) {
    set_err(err_buf, err_cap, "metallib payload empty or oversized");
    return false;
  }

  air2_metallib_index_t idx;
  memset(&idx, 0, sizeof(idx));
  air2_status_t st = air2_metallib_inspect(mlib, mlib_len, &idx, err_buf, err_cap);
  if (st != AIR2_OK) {
    if (err_buf && err_cap > 0 && err_buf[0] == '\0') {
      set_err(err_buf, err_cap, "failed to inspect metallib archive");
    }
    air2_index_free(&idx);
    return false;
  }

  size_t need_names = kido_air2_encode_all_names(&idx, include_graphics, NULL, 0);
  size_t names_cap = (need_names < max_names_bytes) ? need_names : max_names_bytes;
  char *names_buf = NULL;
  size_t names_len = 0;
  if (names_cap > 0) {
    names_buf = (char *)malloc(names_cap);
    if (!names_buf) {
      air2_index_free(&idx);
      set_err(err_buf, err_cap, "host OOM allocating metallib function name list");
      return false;
    }
    names_len = kido_air2_encode_all_names(&idx, include_graphics, names_buf, names_cap);
  }
  air2_index_free(&idx);

  *out_names = names_buf;
  *out_names_len = names_len;
  return true;
}

bool kido_air2_inspect_metallib_names(const uint8_t *mlib,
                                      size_t mlib_len,
                                      char **out_names,
                                      size_t *out_names_len,
                                      size_t max_names_bytes,
                                      char *err_buf,
                                      size_t err_cap) {
  return kido_air2_inspect_metallib_names_ex(mlib, mlib_len, false, out_names, out_names_len,
                                             max_names_bytes, err_buf, err_cap);
}

bool kido_air2_find_metallib_fn_type(const uint8_t *mlib,
                                     size_t mlib_len,
                                     const char *fn_name,
                                     uint32_t *out_mtl_fn_type,
                                     char *err_buf,
                                     size_t err_cap) {
  if (out_mtl_fn_type) *out_mtl_fn_type = 0u;
  if (err_buf && err_cap > 0) err_buf[0] = '\0';

  if (!mlib || mlib_len == 0 || mlib_len > KIDO_METALLIB_MAX_BYTES || !fn_name ||
      fn_name[0] == '\0' || !out_mtl_fn_type) {
    set_err(err_buf, err_cap, "invalid metallib function lookup request");
    return false;
  }

  air2_metallib_index_t idx;
  memset(&idx, 0, sizeof(idx));
  air2_status_t st = air2_metallib_inspect(mlib, mlib_len, &idx, err_buf, err_cap);
  if (st != AIR2_OK) {
    if (err_buf && err_cap > 0 && err_buf[0] == '\0') {
      set_err(err_buf, err_cap, "failed to inspect metallib archive");
    }
    air2_index_free(&idx);
    return false;
  }

  bool found = false;
  for (size_t i = 0; i < idx.count; i++) {
    if (idx.funcs[i].name && strcmp(idx.funcs[i].name, fn_name) == 0) {
      *out_mtl_fn_type = kido_air2_fn_type_to_mtl(idx.funcs[i].fn_type);
      found = (*out_mtl_fn_type != 0u);
      break;
    }
  }
  air2_index_free(&idx);
  if (!found) {
    set_err(err_buf, err_cap, "function not found in metallib archive");
    return false;
  }
  return true;
}

bool kido_air2_session_init(kido_air2_session_t *sess) {
  if (!sess) return false;
  sess->ctx = NULL;
  if (air2_abi_version() != AIR2_ABI_VERSION) return false;
  sess->ctx = air2_context_create();
  return sess->ctx != NULL;
}

void kido_air2_session_destroy(kido_air2_session_t *sess) {
  if (!sess) return;
  if (sess->ctx) {
    air2_context_destroy(sess->ctx);
    sess->ctx = NULL;
  }
}

static bool compile_air_input(kido_air2_session_t *sess,
                              const uint8_t *input,
                              size_t input_len,
                              uint32_t input_format,
                              const char *fn_name,
                              const air2_target_caps_t *caps,
                              kido_air2_spirv_t *out,
                              char *err_buf,
                              size_t err_cap) {
  if (out) memset(out, 0, sizeof(*out));
  if (err_buf && err_cap > 0) err_buf[0] = '\0';

  if (!sess || !sess->ctx || !input || input_len == 0 || input_len > KIDO_METALLIB_MAX_BYTES ||
      !fn_name || fn_name[0] == '\0' || !caps || !out) {
    set_err(err_buf, err_cap, "invalid air2 compile request");
    return false;
  }

  air2_compile_result_t res;
  memset(&res, 0, sizeof(res));
  air2_status_t st = air2_context_compile(sess->ctx, input, input_len, input_format,
                                          AIR2_TARGET_SPIRV, fn_name, caps, &res, err_buf, err_cap);
  if (st != AIR2_OK) {
    air2_result_free(&res);
    if (err_buf && err_cap > 0 && err_buf[0] == '\0') {
      set_err(err_buf, err_cap, "air2 SPIR-V compilation failed");
    }
    return false;
  }

  if (res.target_format != AIR2_TARGET_SPIRV || !res.data || res.data_len < 20u ||
      (res.data_len & 3u) != 0u || res.data_len > KIDO_AIR2_MAX_SPIRV_BYTES) {
    air2_result_free(&res);
    set_err(err_buf, err_cap, "air2 returned invalid SPIR-V output");
    return false;
  }

  uint32_t magic = 0;
  memcpy(&magic, res.data, sizeof(magic));
  if (magic != KIDO_SPIRV_MAGIC) {
    air2_result_free(&res);
    set_err(err_buf, err_cap, "air2 returned output with invalid SPIR-V magic");
    return false;
  }

  uint32_t *words = (uint32_t *)malloc(res.data_len);
  if (!words) {
    air2_result_free(&res);
    set_err(err_buf, err_cap, "host OOM copying compiled SPIR-V");
    return false;
  }
  memcpy(words, res.data, res.data_len);

  out->words = words;
  out->bytes = res.data_len;
  out->binding_mask = res.binding_mask;
  out->readonly_mask = res.readonly_mask;
  air2_result_free(&res);
  return true;
}

bool kido_air2_compile_metallib(kido_air2_session_t *sess,
                                const uint8_t *mlib,
                                size_t mlib_len,
                                const char *fn_name,
                                const air2_target_caps_t *caps,
                                kido_air2_spirv_t *out,
                                char *err_buf,
                                size_t err_cap) {
  uint32_t mtl_fn_type = 0u;
  (void)kido_air2_find_metallib_fn_type(mlib, mlib_len, fn_name, &mtl_fn_type, NULL, 0);
  if (!compile_air_input(sess, mlib, mlib_len, AIR2_INPUT_METALLIB, fn_name, caps, out, err_buf,
                         err_cap)) {
    return false;
  }
  out->mtl_fn_type = mtl_fn_type;
  return true;
}

bool kido_air2_compile_bitcode(kido_air2_session_t *sess,
                               const uint8_t *bc,
                               size_t bc_len,
                               const char *fn_name,
                               const air2_target_caps_t *caps,
                               kido_air2_spirv_t *out,
                               char *err_buf,
                               size_t err_cap) {
  return compile_air_input(sess, bc, bc_len, AIR2_INPUT_AIR_BITCODE, fn_name, caps, out, err_buf,
                           err_cap);
}

void kido_air2_spirv_free(kido_air2_spirv_t *spv) {
  if (!spv) return;
  free(spv->words);
  memset(spv, 0, sizeof(*spv));
}
