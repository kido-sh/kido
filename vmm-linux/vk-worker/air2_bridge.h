/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * C99 adapter between kido-vk-worker and the standalone kido-sh/air2 compiler
 * library (include/air2.h + libair2.a).
 */
#ifndef KIDO_AIR2_BRIDGE_H
#define KIDO_AIR2_BRIDGE_H

#include "air2.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIDO_METALLIB_MAX_BYTES (256u * 1024u * 1024u)
#define KIDO_AIR2_LOCAL_SIZE_SPEC_ID_BASE 65536u
#define KIDO_AIR2_MAX_SPIRV_BYTES (8u << 20)

/* Hardware capabilities gathered from Vulkan physical device queries. */
typedef struct kido_air2_hw_info {
  bool has_float16;
  bool has_bfloat16;
  bool has_int16;
  bool has_int8;
  bool has_storage_16bit;
  bool has_storage_8bit;
  bool has_int64;
  bool has_coop_matrix_fp16_8x8;
  bool has_coop_matrix_fp32_8x8;
  uint32_t max_workgroup_memory;
  uint32_t subgroup_ops;
  uint32_t subgroup_size;
  uint32_t ssbo_offset_align;
} kido_air2_hw_info_t;

/* Portable summary of a Vulkan VkCooperativeMatrixPropertiesKHR entry. */
typedef struct kido_air2_coop_mode {
  uint32_t m_size;
  uint32_t n_size;
  uint32_t k_size;
  uint32_t a_bits;
  uint32_t b_bits;
  uint32_t c_bits;
  uint32_t result_bits;
  bool all_float;
  bool is_subgroup_scope;
  bool saturating_accum;
} kido_air2_coop_mode_t;

/* Owned SPIR-V output copied out of libair2 for use by kido-vk-worker. */
typedef struct kido_air2_spirv {
  uint32_t *words;
  size_t bytes;
  uint32_t binding_mask;
  uint32_t readonly_mask;
  uint32_t mtl_fn_type; /* 1=vertex, 2=fragment, 3=kernel, 0=unknown */
} kido_air2_spirv_t;

/* Reusable air2 compiler session backed by air2_context_t. */
typedef struct kido_air2_session {
  air2_context_t *ctx;
} kido_air2_session_t;

/*
 * Evaluate reported Vulkan cooperative matrix modes to determine whether air2
 * may emit SPV_KHR_cooperative_matrix 8x8 FP16 or FP32 instructions.
 *
 * Enabling has_coop_matrix_fp16_8x8 requires both 8x8x8 f16*f16+f16->f16 and
 * 8x8x8 f16*f16+f32->f32 subgroup modes plus FP16 storage support, because
 * air2 lowers both homogeneous and mixed-precision FP16 MMA under that flag.
 */
void kido_air2_eval_coop_matrix_modes(const kido_air2_coop_mode_t *modes,
                                      size_t count,
                                      bool has_fp16_storage,
                                      bool *out_fp16_8x8,
                                      bool *out_fp32_8x8);

/*
 * Populate a versioned air2_target_caps_t descriptor from Vulkan device
 * capabilities using the VulkanGeneric preset and SpecId base 65536.
 */
bool kido_air2_build_caps(const kido_air2_hw_info_t *hw, air2_target_caps_t *out_caps);

/* Convert AIR2_FN_{VERTEX,FRAGMENT,COMPUTE} (0,1,2) to Apple MTLFunctionType (1,2,3). */
uint32_t kido_air2_fn_type_to_mtl(uint8_t air2_fn_type);

/*
 * Encode NUL-separated compute kernel names from an air2_metallib_index_t into
 * out_buf (same wire format as msl_extract_kernel_names). When out_buf is NULL,
 * returns the exact byte length required for all compute kernel names.
 */
size_t kido_air2_encode_compute_names(const air2_metallib_index_t *idx,
                                      char *out_buf,
                                      size_t out_cap);

/*
 * Encode NUL-separated function names from an air2_metallib_index_t into out_buf.
 * When include_graphics is true, includes vertex, fragment, and compute functions;
 * when false, includes only compute kernels.
 */
size_t kido_air2_encode_all_names(const air2_metallib_index_t *idx,
                                  bool include_graphics,
                                  char *out_buf,
                                  size_t out_cap);

/*
 * Inspect a .metallib archive via libair2 and allocate a NUL-separated buffer
 * of compute kernel names bounded by max_names_bytes. Caller frees *out_names.
 */
bool kido_air2_inspect_metallib_names(const uint8_t *mlib,
                                      size_t mlib_len,
                                      char **out_names,
                                      size_t *out_names_len,
                                      size_t max_names_bytes,
                                      char *err_buf,
                                      size_t err_cap);

/*
 * Inspect a .metallib archive via libair2 and allocate a NUL-separated buffer
 * of function names (all stages when include_graphics is true, compute-only
 * otherwise), bounded by max_names_bytes. Caller frees *out_names.
 */
bool kido_air2_inspect_metallib_names_ex(const uint8_t *mlib,
                                         size_t mlib_len,
                                         bool include_graphics,
                                         char **out_names,
                                         size_t *out_names_len,
                                         size_t max_names_bytes,
                                         char *err_buf,
                                         size_t err_cap);

/*
 * Look up a function by name in a .metallib archive and return its Apple
 * MTLFunctionType (1=vertex, 2=fragment, 3=kernel).
 */
bool kido_air2_find_metallib_fn_type(const uint8_t *mlib,
                                     size_t mlib_len,
                                     const char *fn_name,
                                     uint32_t *out_mtl_fn_type,
                                     char *err_buf,
                                     size_t err_cap);

/* Initialize and destroy a reusable air2 compiler session. */
bool kido_air2_session_init(kido_air2_session_t *sess);
void kido_air2_session_destroy(kido_air2_session_t *sess);

/*
 * Compile a compute kernel from a .metallib archive or raw AIR bitcode into
 * validated Vulkan 1.3 SPIR-V words. On success, caller owns out->words and
 * releases it with kido_air2_spirv_free(out) or free(out->words).
 */
bool kido_air2_compile_metallib(kido_air2_session_t *sess,
                                const uint8_t *mlib,
                                size_t mlib_len,
                                const char *fn_name,
                                const air2_target_caps_t *caps,
                                kido_air2_spirv_t *out,
                                char *err_buf,
                                size_t err_cap);

bool kido_air2_compile_bitcode(kido_air2_session_t *sess,
                               const uint8_t *bc,
                               size_t bc_len,
                               const char *fn_name,
                               const air2_target_caps_t *caps,
                               kido_air2_spirv_t *out,
                               char *err_buf,
                               size_t err_cap);

void kido_air2_spirv_free(kido_air2_spirv_t *spv);

#ifdef __cplusplus
}
#endif

#endif /* KIDO_AIR2_BRIDGE_H */
