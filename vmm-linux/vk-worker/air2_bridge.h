/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * C99 adapter between kido-vk-worker and the standalone kido-sh/air2 compiler
 * library (include/air2.h + libair2.{a,so}).
 *
 * When built with -DKIDO_HAVE_AIR2, calls libair2 symbols directly.
 * Otherwise, optionally loads libair2 at runtime via dlopen().
 */
#ifndef KIDO_AIR2_BRIDGE_H
#define KIDO_AIR2_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef KIDO_HAVE_AIR2
#include "air2.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

#ifndef KIDO_HAVE_AIR2
#define AIR2_ABI_VERSION 1u

#define AIR2_SUBGROUP_BASIC            (1u << 0)
#define AIR2_SUBGROUP_VOTE             (1u << 1)
#define AIR2_SUBGROUP_ARITHMETIC       (1u << 2)
#define AIR2_SUBGROUP_BALLOT           (1u << 3)
#define AIR2_SUBGROUP_SHUFFLE          (1u << 4)
#define AIR2_SUBGROUP_SHUFFLE_RELATIVE (1u << 5)
#define AIR2_SUBGROUP_CLUSTERED        (1u << 6)
#define AIR2_SUBGROUP_ALL                                                      \
  (AIR2_SUBGROUP_BASIC | AIR2_SUBGROUP_VOTE | AIR2_SUBGROUP_ARITHMETIC |       \
   AIR2_SUBGROUP_BALLOT | AIR2_SUBGROUP_SHUFFLE |                              \
   AIR2_SUBGROUP_SHUFFLE_RELATIVE)

#define AIR2_INPUT_METALLIB    1u
#define AIR2_INPUT_AIR_BITCODE 2u
#define AIR2_INPUT_MSL_SOURCE  3u

#define AIR2_TARGET_SPIRV 1u
#define AIR2_TARGET_WGSL  2u
#define AIR2_TARGET_GLSL  3u

#define AIR2_FN_VERTEX   0u
#define AIR2_FN_FRAGMENT 1u
#define AIR2_FN_COMPUTE  2u

#define AIR2_TEX_BIND_BASE       32u
#define AIR2_SAMP_BIND_BASE      48u
#define AIR2_INPUT_ATT_BIND_BASE 64u
#define AIR2_LOCAL_SIZE_ID_BASE  65536u
#define AIR2_MAX_IMMEDIATE_BYTES 256u

typedef enum air2_status {
  AIR2_OK = 0,
  AIR2_ERR_INVALID_ARG = 1,
  AIR2_ERR_PARSE = 2,
  AIR2_ERR_NOT_FOUND = 3,
  AIR2_ERR_ARCH_MISMATCH = 4,
  AIR2_ERR_COMPILE = 5,
  AIR2_ERR_UNSUPPORTED = 6,
  AIR2_ERR_NO_FRONTEND = 7,
  AIR2_ERR_NO_BACKEND = 8,
  AIR2_ERR_INTERNAL = 9
} air2_status_t;

typedef enum air2_profile {
  AIR2_PROFILE_VULKAN_GENERIC = 0,
  AIR2_PROFILE_HIKARI_G18 = 1,
  AIR2_PROFILE_MALI_PANVK = 2,
  AIR2_PROFILE_BROADCOM_V3D = 3,
  AIR2_PROFILE_WEBGPU = 4
} air2_profile_t;

typedef struct air2_target_caps {
  uint32_t struct_size;
  uint32_t abi_version;
  uint32_t local_size_spec_id_base;
  uint32_t max_workgroup_memory;
  uint32_t subgroup_ops;
  uint32_t subgroup_size;
  uint32_t ssbo_offset_align;
  uint32_t wgsl_workgroup_size[3];
  bool has_float16;
  bool has_bfloat16;
  bool has_int16;
  bool has_int8;
  bool has_storage_16bit;
  bool has_storage_8bit;
  bool has_int64;
  bool has_coop_matrix_fp16_8x8;
  bool has_coop_matrix_fp32_8x8;
  bool has_ray_query;
  bool has_subgroup_extended_types;
  bool has_stencil_export;
  uint32_t max_immediate_bytes;
  uint32_t reserved[7];
} air2_target_caps_t;

typedef struct air2_metallib_func {
  char *name;
  uint8_t fn_type;
  uint8_t _pad[7];
  size_t bitcode_len;
} air2_metallib_func_t;

typedef struct air2_metallib_index {
  air2_metallib_func_t *funcs;
  size_t count;
} air2_metallib_index_t;

typedef struct air2_compile_result {
  uint8_t *data;
  size_t data_len;
  uint32_t target_format;
  uint32_t binding_mask;
  uint32_t readonly_mask;
  uint32_t workgroup_size[3];
  char *entry_point;
} air2_compile_result_t;

typedef struct air2_graphics_info {
  uint32_t struct_size;
  uint32_t abi_version;
  uint8_t fn_type;
  uint8_t _pad[3];
  uint32_t bind_group;
  uint32_t texture_mask;
  uint32_t sampler_mask;
  uint32_t vertex_input_mask;
  uint32_t color_output_mask;
  uint32_t varying_count;
  bool writes_depth;
  bool early_fragment_tests;
  bool writes_stencil;
  bool uses_layer;
  uint32_t immediate_slot;
  uint32_t immediate_size;
  uint32_t accel_struct_mask;
  uint32_t color_input_mask;
  uint32_t reserved[4];
} air2_graphics_info_t;

typedef struct air2_msl_macro {
  const char *key;
  size_t key_len;
  const char *val;
  size_t val_len;
} air2_msl_macro_t;

typedef struct air2_context air2_context_t;
#endif /* !KIDO_HAVE_AIR2 */

#define KIDO_METALLIB_MAX_BYTES (256u * 1024u * 1024u)
#define KIDO_AIR2_LOCAL_SIZE_SPEC_ID_BASE 65536u
#define KIDO_AIR2_MAX_SPIRV_BYTES (8u << 20)
#define KIDO_AIR2_MAX_GLSL_BYTES (8u << 20)
#define KIDO_AIR2_MAX_IMMEDIATE_BYTES 256u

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
  bool has_ray_query;
  bool has_subgroup_extended_types;
  bool has_stencil_export;
  uint32_t max_workgroup_memory;
  uint32_t subgroup_ops;
  uint32_t subgroup_size;
  uint32_t ssbo_offset_align;
  uint32_t max_immediate_bytes;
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
  uint32_t immediate_slot;
  uint32_t immediate_size;
  uint32_t accel_struct_mask;
} kido_air2_spirv_t;

/* Owned GLSL 450 output translated from MSL source via libair2. */
typedef struct kido_air2_glsl {
  char *glsl;
  size_t bytes;
  uint32_t binding_mask;
  uint32_t readonly_mask;
  uint32_t mtl_fn_type; /* 1=vertex, 2=fragment, 3=kernel, 0=unknown */
  air2_graphics_info_t ginfo;
} kido_air2_glsl_t;

/* Reusable air2 compiler session backed by air2_context_t. */
typedef struct kido_air2_session {
  air2_context_t *ctx;
} kido_air2_session_t;

/* Returns true when libair2 is linked or loaded dynamically with ABI v1. */
bool kido_air2_available(void);

/*
 * Evaluate reported Vulkan cooperative matrix modes to determine whether air2
 * may emit SPV_KHR_cooperative_matrix 8x8 FP16 or FP32 instructions.
 */
void kido_air2_eval_coop_matrix_modes(const kido_air2_coop_mode_t *modes,
                                      size_t count,
                                      bool has_fp16_storage,
                                      bool *out_fp16_8x8,
                                      bool *out_fp32_8x8);

/*
 * Compute the effective PushConstant / AddressSpace::Immediate byte cap from
 * Vulkan device maxPushConstantsSize and an opt-in requested cap. Clamped to
 * KIDO_AIR2_MAX_IMMEDIATE_BYTES (256B), aligned down to 4 bytes, or 0 when
 * disabled or unsupported (< 128B Vulkan spec minimum).
 */
uint32_t kido_air2_effective_immediate_bytes(uint32_t dev_max_push_bytes,
                                             uint32_t requested_cap);

/*
 * Populate a versioned air2_target_caps_t descriptor from Vulkan device
 * capabilities using the VulkanGeneric preset and SpecId base 65536.
 */
bool kido_air2_build_caps(const kido_air2_hw_info_t *hw, air2_target_caps_t *out_caps);

/* Convert AIR2_FN_{VERTEX,FRAGMENT,COMPUTE} (0,1,2) to Apple MTLFunctionType (1,2,3). */
uint32_t kido_air2_fn_type_to_mtl(uint8_t air2_fn_type);

/* Encode NUL-separated compute kernel names from an air2_metallib_index_t. */
size_t kido_air2_encode_compute_names(const air2_metallib_index_t *idx,
                                      char *out_buf,
                                      size_t out_cap);

/* Encode NUL-separated function names from an air2_metallib_index_t. */
size_t kido_air2_encode_all_names(const air2_metallib_index_t *idx,
                                  bool include_graphics,
                                  char *out_buf,
                                  size_t out_cap);

/* Inspect a .metallib archive via libair2 for compute kernel names. */
bool kido_air2_inspect_metallib_names(const uint8_t *mlib,
                                      size_t mlib_len,
                                      char **out_names,
                                      size_t *out_names_len,
                                      size_t max_names_bytes,
                                      char *err_buf,
                                      size_t err_cap);

/* Inspect a .metallib archive via libair2 for compute or all-stage function names. */
bool kido_air2_inspect_metallib_names_ex(const uint8_t *mlib,
                                         size_t mlib_len,
                                         bool include_graphics,
                                         char **out_names,
                                         size_t *out_names_len,
                                         size_t max_names_bytes,
                                         char *err_buf,
                                         size_t err_cap);

/* Inspect MSL source via libair2 (AIR2_INPUT_MSL_SOURCE) for function names. */
bool kido_air2_inspect_msl_names(const char *src,
                                 size_t src_len,
                                 bool include_graphics,
                                 char **out_names,
                                 size_t *out_names_len,
                                 size_t max_names_bytes,
                                 char *err_buf,
                                 size_t err_cap);

/* Look up a function by name in a .metallib archive and return MTLFunctionType. */
bool kido_air2_find_metallib_fn_type(const uint8_t *mlib,
                                     size_t mlib_len,
                                     const char *fn_name,
                                     uint32_t *out_mtl_fn_type,
                                     char *err_buf,
                                     size_t err_cap);

/* Initialize and destroy a reusable air2 compiler session. */
bool kido_air2_session_init(kido_air2_session_t *sess);
void kido_air2_session_destroy(kido_air2_session_t *sess);

/* Compile a function from a .metallib archive or raw AIR bitcode to SPIR-V. */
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

/*
 * Translate a single named function from MSL source into Vulkan 1.3 GLSL 450
 * through libair2's unified AIR2_INPUT_MSL_SOURCE frontend.
 */
bool kido_air2_compile_msl_glsl(kido_air2_session_t *sess,
                                const char *src,
                                size_t src_len,
                                const air2_msl_macro_t *macros,
                                size_t num_macros,
                                const char *fn_name,
                                bool allow_graphics,
                                const air2_target_caps_t *caps,
                                kido_air2_glsl_t *out,
                                char *err_buf,
                                size_t err_cap);

/*
 * Compile a single named function from MSL source directly into Vulkan 1.3
 * SPIR-V through libair2's unified AIR2_INPUT_MSL_SOURCE frontend.
 */
bool kido_air2_compile_msl_spirv(kido_air2_session_t *sess,
                                 const char *src,
                                 size_t src_len,
                                 const air2_msl_macro_t *macros,
                                 size_t num_macros,
                                 const char *fn_name,
                                 bool allow_graphics,
                                 const air2_target_caps_t *caps,
                                 kido_air2_spirv_t *out,
                                 char *err_buf,
                                 size_t err_cap);

void kido_air2_spirv_free(kido_air2_spirv_t *spv);
void kido_air2_glsl_free(kido_air2_glsl_t *glsl);

#ifdef __cplusplus
}
#endif

#endif /* KIDO_AIR2_BRIDGE_H */
