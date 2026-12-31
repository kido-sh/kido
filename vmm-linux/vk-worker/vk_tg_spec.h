/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Dynamic SPIR-V Workgroup array length specialization for Metal
 * setThreadgroupMemoryLength:atIndex: (KMTL_CMD_SET_TG_MEM).
 */
#ifndef KIDO_VK_TG_SPEC_H
#define KIDO_VK_TG_SPEC_H

#include "kmtl_proto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KMTL_MAX_TG_MEM_SLOTS KMTL_MAX_BUFFER_SLOTS
#define KIDO_VK_TG_SPEC_MAX_VARIANTS 8u
#define KIDO_VK_TG_SPEC_MIN_BYTES 16u
#define KIDO_VK_TG_SPEC_MAX_SPIRV_BYTES (8u * 1024u * 1024u)

typedef struct {
  uint32_t slot_index;
  uint32_t var_id;
  uint32_t ptr_ty_id;
  uint32_t arr_ty_id;
  uint32_t elem_ty_id;
  uint32_t len_const_id;
  uint32_t elem_bytes;
  uint32_t orig_elems;
  uint32_t orig_bytes;
  uint8_t len_int_width;
  uint8_t len_int_signedness;
} kido_vk_tg_var_info_t;

typedef struct {
  uint32_t num_vars;
  bool has_unresolved_static_wg;
  uint32_t static_wg_bytes;
  uint32_t slot_mask;
  kido_vk_tg_var_info_t vars[KMTL_MAX_TG_MEM_SLOTS];
} kido_vk_tg_spec_plan_t;

/*
 * Quantize a requested threadgroup byte length into a small set of size classes
 * (256 B multiples up to 1 KiB, powers of two above 1 KiB), clamped to
 * [KIDO_VK_TG_SPEC_MIN_BYTES, max_wg_bytes]. Returns 0 when requested_bytes is 0
 * or max_wg_bytes is below KIDO_VK_TG_SPEC_MIN_BYTES.
 */
uint32_t kido_vk_tg_spec_quantize_bytes(uint32_t requested_bytes, uint32_t max_wg_bytes);

/*
 * Inspect a SPIR-V compute module for dynamic StorageClass Workgroup OpTypeArray
 * variables identified via explicit canonical slot names (tg_dyn_slot_<slot> or
 * _kmtl_tg<slot>). Static Workgroup variables are accounted in static_wg_bytes;
 * if any static Workgroup variable size cannot be deterministically resolved,
 * specialization fails closed (has_unresolved_static_wg = true, num_vars = 0).
 *
 * Returns true if the module is valid SPIR-V (even when num_vars == 0).
 * Returns false if the SPIR-V module is malformed or out of bounds.
 */
bool kido_vk_tg_spec_inspect(const uint32_t *words,
                             size_t bytes,
                             kido_vk_tg_spec_plan_t *out_plan);

/*
 * Return true iff any dynamic Workgroup variable in plan receives a request
 * strictly larger than its base SPIR-V array byte size (requires TG growth).
 */
bool kido_vk_tg_spec_needs_growth(const kido_vk_tg_spec_plan_t *plan,
                                  const uint32_t req_bytes[KMTL_MAX_TG_MEM_SLOTS]);

/*
 * Resolve quantized per-slot byte sizes for pipeline cache lookup from the
 * current compute encoder's requested threadgroup lengths.
 * Sets *out_need_spec = true iff at least one dynamic Workgroup variable differs
 * from its base SPIR-V byte size and total Workgroup memory fits in max_wg_bytes.
 */
void kido_vk_tg_spec_resolve_key(const kido_vk_tg_spec_plan_t *plan,
                                 const uint32_t req_bytes[KMTL_MAX_TG_MEM_SLOTS],
                                 uint32_t max_wg_bytes,
                                 uint32_t out_eff_bytes[KMTL_MAX_TG_MEM_SLOTS],
                                 bool *out_need_spec);

/*
 * Produce a specialized SPIR-V module with dynamic Workgroup array lengths
 * updated to target_bytes[slot_index]. Never mutates shared OpConstant,
 * OpTypeArray, or OpTypePointer definitions used by other variables or
 * instructions; allocates fresh SPIR-V IDs whenever isolation is required.
 *
 * Caller frees *out_words with free().
 */
bool kido_vk_spv_specialize_tg_mem(const uint32_t *in_words,
                                   size_t in_bytes,
                                   const kido_vk_tg_spec_plan_t *plan,
                                   const uint32_t target_bytes[KMTL_MAX_TG_MEM_SLOTS],
                                   uint32_t max_wg_bytes,
                                   uint32_t **out_words,
                                   size_t *out_bytes);

#endif /* KIDO_VK_TG_SPEC_H */
